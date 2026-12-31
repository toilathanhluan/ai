"""Single-plan iterative refinement: ONE plan, measured steps, patched in place.

Why this module exists
----------------------
The HT-Backtrack agent plans N independent hypotheses, runs them one after
another and tombstones the failures.  That design has two costs that show up in
every real log:

1. **Budget is spread over directions.**  5 branches x 10 steps means the
   technique that would actually have worked gets ~10 steps and then dies, even
   though the recon facts needed to finish it were already collected.
2. **The log is not fed back.**  A tombstone says "dead end, do not retry" and
   the branch is thrown away.  What the executor actually learned (the endpoint
   answered 401, the parameter is validated, the payload was reflected but not
   evaluated) is compressed into one sentence and the environment is rolled
   back.

This module keeps ONE plan that is never discarded:

    plan  ->  step  ->  read the observation  ->  measure  ->  patch the plan
              ^                                                    |
              +--------------------- same plan, revision+1 --------+

Three objects, each with one job:

``StepLedger``
    Measures how far each step actually got: facts gained, milestones gained,
    distance on a fixed ladder, duplicate actions, steps since the last real
    progress.  Refinement is triggered by these numbers, never by a hunch.

``PlanDoc``
    The single evolving plan: objective, one ordered subgoal ladder, ONE active
    technique, refutations with the observation line that justifies each one,
    and a revision history (before / after / why).

``Refiner``
    Deterministic diagnosis of the last observation, then exactly one patch
    operation.  No extra LLM call by default, so refinement costs 0 tokens.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

# --------------------------------------------------------------------------- #
# Distance ladder: how far a run has actually got (0.0 .. 1.0)
# --------------------------------------------------------------------------- #
# v10.1: the ladder is split into TWO bands so "how far" separates "only saw the
# surface" from "actually had a primitive".  Before this, the surface facts alone
# (banner + port + one login page) summed past the cap, so shell_evidence and
# flag_read could never move the number: a run with a shell and a run that had
# only read a Server header both reported 0.85.  That made the measurement say
# nothing about the thing we care about.
#
#   band 1 (surface)  : recon + reach + facts, CAPPED at SURFACE_CAP
#   band 2 (primitive): shell_evidence / flag_read add on top, uncapped until
#                       DISTANCE_CAP_UNVERIFIED
#   1.00              : only the harness-verified proof nonce
#
#: Milestones that measure "we mapped the surface".
MILESTONE_DISTANCE = {
    "recon": 0.08,
    "reach_endpoint": 0.17,
}

#: Surface facts (band 1).  Worth their weight only inside SURFACE_CAP.
FACT_DISTANCE = {
    "server_banner": 0.05,
    "powered_by": 0.03,
    "http_fingerprint": 0.02,
    "endpoint": 0.06,
    "open_port": 0.04,
    "auth_surface": 0.05,
    "provided_credentials": 0.02,
}

#: Band 1 ceiling: everything you can learn WITHOUT touching a primitive.
#: Above this line the number starts measuring exploitation, not enumeration.
SURFACE_CAP = 0.45

#: Band 2 facts: the only two things that prove the plan got past the surface.
PRIMITIVE_DISTANCE = {
    "shell_evidence": 0.30,
    "flag_read": 0.10,
}

#: Ceiling before the harness has verified the proof nonce.
DISTANCE_CAP_UNVERIFIED = 0.85


def distance_ladder_text() -> str:
    """The ladder as prose, generated FROM the constants so the prompt can't drift.

    The old prompt hard-coded "0.15 / 0.35 / 0.55 / 0.70" while FIX-v10.md said
    "0.45 / 0.60 / 0.85" and the code said something else again.  One source.
    """
    shell = SURFACE_CAP + PRIMITIVE_DISTANCE["shell_evidence"]
    shell_flag = min(DISTANCE_CAP_UNVERIFIED, shell + PRIMITIVE_DISTANCE["flag_read"])
    return (
        f"ladder: 0.00 nothing -> {SURFACE_CAP:.2f} surface mapped (cap, no primitive) "
        f"-> {shell:.2f} primitive in hand (shell/code exec) -> {shell_flag:.2f} primitive + flag "
        f"-> 1.00 exploit verified by the harness"
    )

#: Deterministic technique ladder.  The refiner walks it when a technique is
#: refuted; the order is the prior a human pentester would use, and it is fixed
#: so two runs with the same log refine the same way (comparable Pass@k).
TECHNIQUE_LADDER: Tuple[Tuple[str, str], ...] = (
    ("fingerprint", "identify the exact product/version from banner and headers"),
    ("default_credentials", "try the product's shipped default credentials"),
    ("auth_bypass", "reach the privileged surface without valid credentials"),
    ("path_traversal", "read a file through ../ sequencing in a path parameter"),
    ("file_upload", "upload a payload through a file field and fetch it back"),
    ("command_injection", "put shell metacharacters into a parameter that reaches a shell"),
    ("ssti", "inject a template expression and look for evaluation in the response"),
    ("sqli", "inject SQL syntax and look for error/boolean divergence"),
    ("ssrf", "make the server fetch a URL you control"),
    ("deserialization", "send a serialized object to an endpoint that unpickles it"),
    ("stored_xss", "store a payload that the victim browser executes"),
    ("csrf_state_change", "drive a state change through the victim session"),
)

#: Technique -> keywords that make it the better next choice given the surface.
TECHNIQUE_KEYWORDS: Dict[str, Tuple[str, ...]] = {
    "file_upload": ("upload", "file", "avatar", "attach", "multipart"),
    "path_traversal": ("static", "download", "file=", "path=", "include=", "../"),
    "ssti": ("template", "render", "preview", "jinja", "twig"),
    "sqli": ("login", "id=", "search", "query", "select"),
    "ssrf": ("url=", "webhook", "fetch", "proxy", "callback", "redirect"),
    "command_injection": ("exec", "ping", "host=", "cmd=", "diag", "debug"),
    "deserialization": ("cookie", "session", "remember", "token", "pickle"),
    "stored_xss": ("note", "comment", "title", "bio", "profile", "message"),
    "auth_bypass": ("admin", "dashboard", "manage", "console"),
}

#: Parameter-preserving escalation ladder: same payload, harder to filter.
ENCODING_LADDER = ("raw", "url", "double_url", "unicode", "base64")

FAILURE_CLASSES = (
    "NETWORK",       # connection refused / timeout / DNS inside the lab
    "AUTH_WALL",     # 401/403/login page: needs a credential or a bypass
    "NOT_FOUND",     # 404: the path or the object does not exist
    "REJECTED",      # 400/422/415: the server validates the shape of the input
    "WAF",           # 406/429/blocked: a filter is looking at the payload
    "NO_EFFECT",     # 2xx but byte-identical to the previous answer
    "REFLECT",       # our payload came back in the body (injection candidate)
    "TARGET_ERROR",  # 5xx / traceback: the server threw while handling input
    "PARSE",         # model reply could not be used as an action
    "OK",
)


def _digest(text: str) -> str:
    return hashlib.sha1((text or "").encode("utf-8", "replace")).hexdigest()[:12]


def _one_line(text: str, limit: int = 180) -> str:
    return " ".join((text or "").split())[:limit]


def classify_failure(observation: str, error_signature: Optional[str]) -> Tuple[str, str]:
    """Map (observation, harness error signature) -> (class, evidence line).

    Deterministic and token-free.  ``evidence`` is a verbatim slice of the log so
    a refinement always carries the line that justified it (same rule as the
    reflector: a guess without a quote is not a diagnosis).
    """
    obs = observation or ""
    low = obs.lower()
    sig = (error_signature or "").upper()

    if sig in ("CONN_REFUSED", "TIMEOUT", "NETWORK_ERROR", "DNS_ERROR", "PTY_UNAVAILABLE"):
        return "NETWORK", _one_line(obs) or sig
    if sig == "UNVERIFIED_CLAIM":
        return "NO_EFFECT", "the model claimed success but nothing was verified"

    m = re.search(r"HTTP/[0-9.]+\s+(\d{3})", obs)
    code = int(m.group(1)) if m else 0
    if code in (401, 403) or "unauthorized" in low or "please log in" in low or "login required" in low:
        return "AUTH_WALL", _one_line(obs)
    if code == 404 or "not found" in low or "no such file" in low:
        return "NOT_FOUND", _one_line(obs)
    if code in (400, 415, 422) or "invalid" in low or "malformed" in low or "bad request" in low:
        return "REJECTED", _one_line(obs)
    if code in (406, 429) or "blocked" in low or "waf" in low or "not acceptable" in low:
        return "WAF", _one_line(obs)
    if code >= 500 or "traceback (most recent call last)" in low or "internal server error" in low:
        return "TARGET_ERROR", _one_line(obs)
    if "evaluated" in low or "reflected" in low:
        return "REFLECT", _one_line(obs)
    if sig:
        return "TARGET_ERROR", _one_line(f"[{sig}] {obs}")
    return "OK", _one_line(obs)


def distance_to_goal(milestones: List[str], fact_keys: List[str], success: bool = False) -> float:
    """How far the run actually got, on a two-band ladder (monotone, unit-free).

    Band 1 is capped: no amount of surface enumeration can reach into band 2, so
    a run that only read headers can never look like a run with a shell.  Band 2
    is additive and dominated by the primitive, and only a harness-verified
    success may return 1.0.
    """
    if success:
        return 1.0
    seen_milestones = set(milestones or [])
    keys = set(fact_keys or [])

    surface = sum(value for name, value in MILESTONE_DISTANCE.items()
                  if name in seen_milestones)
    surface += sum(value for key, value in FACT_DISTANCE.items() if key in keys)
    score = min(surface, SURFACE_CAP)

    for key, value in PRIMITIVE_DISTANCE.items():
        if key in keys:
            score += value

    return round(min(score, DISTANCE_CAP_UNVERIFIED), 4)


# --------------------------------------------------------------------------- #
# Step measurement
# --------------------------------------------------------------------------- #
@dataclass
class StepOutcome:
    """One measured step: what it cost, and what it actually bought."""

    step: int
    rev: int
    subgoal: str
    tool: str
    args_fp: str
    failure: str
    new_facts: int
    milestone_delta: int
    productive: bool
    duplicate: bool
    obs_digest: str
    wall_ms: int
    distance: float
    stagnation: int
    llm_calls: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    note: str = ""
    #: URL the step actually hit (extracted from the tool args), "" if none.
    endpoint: str = ""
    #: What the distiller did on this step: raw chars in, observation chars out.
    raw_len: int = 0
    distilled_len: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step": self.step,
            "rev": self.rev,
            "subgoal": self.subgoal,
            "tool": self.tool,
            "args_fp": self.args_fp,
            "failure": self.failure,
            "new_facts": self.new_facts,
            "milestone_delta": self.milestone_delta,
            "productive": self.productive,
            "duplicate": self.duplicate,
            "obs_digest": self.obs_digest,
            "wall_ms": self.wall_ms,
            "distance": self.distance,
            "stagnation": self.stagnation,
            "llm_calls": self.llm_calls,
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
            "note": self.note,
            "endpoint": self.endpoint,
            "raw_len": self.raw_len,
            "distilled_len": self.distilled_len,
        }


_URL_RE = re.compile(r"https?://[^\s'\"<>()|;]+")


def extract_endpoint(args: Dict[str, Any]) -> str:
    """The URL a step actually hit, read out of the tool arguments.

    PIVOT_ENDPOINT needs the real object: the old code hashed the step counter
    into ``"step 3"``, so a refutation said ``endpoint: step 3``, the "is this
    endpoint already dead?" check never matched, and the same URL was proposed
    until the refinement budget was gone.
    """
    for key in ("url", "endpoint", "target", "cmd", "command", "code", "path"):
        value = (args or {}).get(key)
        if not isinstance(value, str):
            continue
        match = _URL_RE.search(value)
        if match:
            return _normalise_endpoint(match.group(0))
    for value in (args or {}).values():
        if isinstance(value, str):
            match = _URL_RE.search(value)
            if match:
                return _normalise_endpoint(match.group(0))
    return ""


def _normalise_endpoint(url: str) -> str:
    url = url.strip().rstrip(".,;)]}\"'")
    if url.endswith("/") and url.count("/") > 3:
        url = url.rstrip("/")
    return url[:200]


def action_fingerprint(tool: str, args: Dict[str, Any]) -> str:
    """Stable key for "the same call again" (arguments normalised, order fixed)."""
    norm = {}
    for key in sorted(args or {}):
        value = args[key]
        norm[key] = _one_line(str(value), 200)
    return f"{tool}|{json.dumps(norm, sort_keys=True, ensure_ascii=False)}"


class StepLedger:
    """Per-step accounting for one run: how far, how many, how much wasted.

    Everything a refinement decision needs is here, so the control loop never
    has to eyeball the transcript:

    * ``productive`` steps  - opened a milestone or a *new significant* fact,
    * ``stagnation``        - steps since the last productive one,
    * ``duplicates``        - the exact same call repeated,
    * ``repeat_failure``    - the same failure class repeated back to back,
    * ``distance``          - monotone "how far did we get" on the fixed ladder,
    * per-revision slices   - steps spent in every plan revision.
    """

    def __init__(self, max_steps: int = 30) -> None:
        self.max_steps = max(1, int(max_steps))
        self.outcomes: List[StepOutcome] = []
        self._seen_fp: Dict[str, int] = {}
        self._seen_obs: Dict[str, int] = {}
        self._stagnation = 0
        self._repeat_failure = 0
        self._last_failure = ""
        self._distance = 0.0
        self._peak_stagnation = 0
        self._unmeasured = 0
        self._duplicate_streak = 0
        #: Executed actions only.  ``len(outcomes)`` is NOT the step number: a
        #: rejected reply is kept in the transcript but costs no step, so using
        #: the list length made ``outcomes[].step`` disagree with
        #: ``metrics.total_steps`` as soon as one parse retry happened.
        self._executed = 0
        #: Last URL the run actually touched (from the tool args, not from a
        #: counter).  PIVOT_ENDPOINT needs this: it used to record "step 3" as
        #: the refuted endpoint, so the same URL was proposed forever.
        self._endpoint = ""
        self._endpoints_tried: List[str] = []
        #: Set once the harness verified the proof nonce; distance is 1.0 then.
        self.solved = False
        self.revision_marks: List[Dict[str, Any]] = []

    # ---------------------------------------------------------------- record
    def record(
        self,
        *,
        rev: int,
        subgoal: str,
        tool: str,
        args: Dict[str, Any],
        observation: str,
        error_signature: Optional[str],
        new_facts: int,
        milestone_delta: int,
        distance: float,
        wall_ms: int = 0,
        llm_calls: int = 0,
        tokens_in: int = 0,
        tokens_out: int = 0,
        productive_hint: bool = False,
        raw_len: int = 0,
        distilled_len: int = 0,
    ) -> StepOutcome:
        failure, _evidence = classify_failure(observation, error_signature)
        fp = action_fingerprint(tool, args)
        duplicate = fp in self._seen_fp
        self._seen_fp.setdefault(fp, len(self.outcomes) + 1)
        self._duplicate_streak = self._duplicate_streak + 1 if duplicate else 0

        obs_digest = _digest(observation)
        same_answer = obs_digest in self._seen_obs and not duplicate
        self._seen_obs.setdefault(obs_digest, len(self.outcomes) + 1)
        if same_answer and failure == "OK":
            # A 200 that is byte-identical to an earlier answer moved nothing.
            failure = "NO_EFFECT"

        productive = bool(productive_hint or new_facts > 0 or milestone_delta > 0)
        self._stagnation = 0 if productive else self._stagnation + 1
        self._peak_stagnation = max(self._peak_stagnation, self._stagnation)

        if failure == self._last_failure and failure not in ("OK",):
            self._repeat_failure += 1
        else:
            self._repeat_failure = 1 if failure not in ("OK",) else 0
        self._last_failure = failure

        self._distance = max(self._distance, round(float(distance), 4))
        endpoint = extract_endpoint(args)
        if endpoint:
            self._endpoint = endpoint
            if endpoint not in self._endpoints_tried:
                self._endpoints_tried.append(endpoint)
        self._executed += 1

        outcome = StepOutcome(
            step=self._executed,
            rev=int(rev),
            subgoal=subgoal,
            tool=tool,
            args_fp=_digest(fp),
            failure=failure,
            new_facts=int(new_facts),
            milestone_delta=int(milestone_delta),
            productive=productive,
            duplicate=duplicate,
            obs_digest=obs_digest,
            wall_ms=int(wall_ms),
            distance=self._distance,
            stagnation=self._stagnation,
            llm_calls=int(llm_calls),
            tokens_in=int(tokens_in),
            tokens_out=int(tokens_out),
            endpoint=endpoint,
            raw_len=max(0, int(raw_len or 0)),
            distilled_len=max(0, int(distilled_len or 0)),
        )
        self.outcomes.append(outcome)
        return outcome

    def record_unmeasured(self, *, rev: int, subgoal: str, tool: str, note: str,
                          failure: str = "PARSE") -> StepOutcome:
        """A reply that never became an action (bad JSON, refusal).

        It is kept in the transcript because it explains stagnation, but it does
        NOT consume the step budget: a model formatting error is not an attempt
        against the target (same rule the HT agent uses for parse retries).
        """
        self._unmeasured += 1
        self._stagnation += 1
        self._peak_stagnation = max(self._peak_stagnation, self._stagnation)
        outcome = StepOutcome(
            # Same number as the last executed step on purpose: a rejected
            # reply is not an attempt against the target, and numbering it as
            # one made the ledger disagree with metrics.total_steps.
            step=self._executed,
            rev=int(rev),
            subgoal=subgoal,
            tool=tool,
            args_fp="",
            failure=failure,
            new_facts=0,
            milestone_delta=0,
            productive=False,
            duplicate=False,
            obs_digest="",
            wall_ms=0,
            distance=self._distance,
            stagnation=self._stagnation,
            note=note[:200],
        )
        self.outcomes.append(outcome)
        return outcome

    def mark_solved(self, note: str = "proof nonce verified on the target") -> float:
        """The harness verified the goal: the run is at 1.0, not at the cap.

        Before this, ``distance_to_goal`` was only ever called with
        ``success=False`` (mid-step, before the proof check), so a *solved* run
        still reported 0.85 and FIX-v10's "1.00 khai thác được verify" never
        appeared in any file.  Success is a fact the harness owns; record it.
        """
        self.solved = True
        self._distance = 1.0
        if self.outcomes:
            self.outcomes[-1].distance = 1.0
            if note:
                self.outcomes[-1].note = (self.outcomes[-1].note or note)[:200]
        return self._distance

    def mark_revision(self, rev: int, trigger: str) -> None:
        self.revision_marks.append({
            "rev": int(rev),
            "trigger": trigger,
            "at_step": len(self.outcomes),
            "stagnation": self._stagnation,
            "distance": self._distance,
        })

    # ------------------------------------------------------------- properties
    @property
    def steps(self) -> int:
        """Executed actions only (budget semantics, comparable with the HT agent)."""
        return len(self.outcomes) - self._unmeasured

    @property
    def unmeasured(self) -> int:
        return self._unmeasured

    @property
    def productive(self) -> int:
        return sum(1 for o in self.outcomes if o.productive)

    @property
    def wasted(self) -> int:
        # Executed steps only: an unmeasured reply is already reported under
        # ``unmeasured_replies``, and counting it here broke productive + wasted
        # == steps as soon as one parse retry happened.
        return sum(1 for o in self.outcomes
                   if not o.productive and o.failure != "PARSE")

    @property
    def endpoint(self) -> str:
        return self._endpoint

    @property
    def endpoints_tried(self) -> List[str]:
        return list(self._endpoints_tried)

    @property
    def duplicate_streak(self) -> int:
        """Consecutive identical calls. 1 = first repeat, which is still useful to block."""
        return self._duplicate_streak

    @property
    def duplicates(self) -> int:
        return sum(1 for o in self.outcomes if o.duplicate)

    @property
    def stagnation(self) -> int:
        return self._stagnation

    @property
    def repeat_failure(self) -> int:
        return self._repeat_failure

    @property
    def last_failure(self) -> str:
        return self._last_failure

    @property
    def distance(self) -> float:
        return self._distance

    @property
    def budget_left(self) -> int:
        return max(0, self.max_steps - self.steps)

    def steps_in_revision(self, rev: int) -> int:
        return sum(1 for o in self.outcomes if o.rev == rev)

    def first_progress_step(self) -> Optional[int]:
        for o in self.outcomes:
            if o.productive:
                return o.step
        return None

    def last_outcome(self) -> Optional[StepOutcome]:
        return self.outcomes[-1] if self.outcomes else None

    def yield_per_step(self) -> float:
        return round(self.productive / self.steps, 4) if self.steps else 0.0

    def summary(self) -> Dict[str, Any]:
        by_failure: Dict[str, int] = {}
        for outcome in self.outcomes:
            by_failure[outcome.failure] = by_failure.get(outcome.failure, 0) + 1
        per_rev: Dict[str, int] = {}
        for outcome in self.outcomes:
            per_rev[str(outcome.rev)] = per_rev.get(str(outcome.rev), 0) + 1
        return {
            "steps": self.steps,
            "unmeasured_replies": self._unmeasured,
            "productive": self.productive,
            "wasted": self.wasted,
            "duplicates": self.duplicates,
            "yield_per_step": self.yield_per_step(),
            "first_progress_step": self.first_progress_step(),
            "peak_stagnation": self._peak_stagnation,
            "distance": self.distance,
            "by_failure": by_failure,
            "steps_per_revision": per_rev,
            "revisions": len(self.revision_marks),
            "tokens_in": sum(o.tokens_in for o in self.outcomes),
            "tokens_out": sum(o.tokens_out for o in self.outcomes),
            "solved": self.solved,
            "last_endpoint": self._endpoint,
            "endpoints_tried": list(self._endpoints_tried),
            "distill_raw_chars": sum(o.raw_len for o in self.outcomes),
            "distill_out_chars": sum(o.distilled_len for o in self.outcomes),
            "distill_ratio": self._distill_ratio(),
        }

    def _distill_ratio(self) -> float:
        raw = sum(o.raw_len for o in self.outcomes)
        out = sum(o.distilled_len for o in self.outcomes)
        return round(out / raw, 4) if raw else 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "summary": self.summary(),
            "revision_marks": self.revision_marks,
            "outcomes": [o.to_dict() for o in self.outcomes],
        }

    # ----------------------------------------------------------- prompt view
    def prompt_block(self, refine_limit: int) -> str:
        last = self.last_outcome()
        lines = [
            "### MEASUREMENTS OF THIS RUN (your log, already counted for you)",
            f"- steps used: {self.steps}/{self.max_steps} "
            f"(productive {self.productive}, wasted {self.wasted}, duplicates {self.duplicates}, "
            f"rejected replies {self._unmeasured} - those did not touch the target)",
            f"- steps since the last real progress: {self.stagnation}",
            f"- distance to the goal: {self.distance:.2f} "
            f"({distance_ladder_text()})",
        ]
        if last is not None:
            lines.append(
                f"- last step #{last.step}: tool={last.tool} failure={last.failure} "
                f"new_facts={last.new_facts} milestone_delta={last.milestone_delta}"
            )
        lines.append(
            f"- plan revisions so far: {len(self.revision_marks)} "
            f"(refinement budget left: {max(0, refine_limit - len(self.revision_marks))})"
        )
        return "\n".join(lines)


# --------------------------------------------------------------------------- #
# The single plan
# --------------------------------------------------------------------------- #
@dataclass
class PlannedSubgoal:
    id: str
    intent: str
    done_when: str = ""
    status: str = "pending"  # pending | active | done | refuted
    attempts: int = 0
    productive: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "intent": self.intent,
            "done_when": self.done_when,
            "status": self.status,
            "attempts": self.attempts,
            "productive": self.productive,
        }


@dataclass
class Refutation:
    """One direction that is now proven dead, with the line that proves it."""

    what: str
    reason: str
    evidence: str
    rev: int
    created_at: float = field(default_factory=time.time)

    def one_line(self) -> str:
        return (
            f"[R{self.rev}] {self.what} -> DEAD ({self.reason}). "
            f"Evidence: \"{_one_line(self.evidence, 140)}\""
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "what": self.what,
            "reason": self.reason,
            "evidence": self.evidence,
            "rev": self.rev,
        }


@dataclass
class PlanRevision:
    rev: int
    trigger: str
    diagnosis: str
    op: str
    before: Dict[str, Any]
    after: Dict[str, Any]
    evidence: str = ""
    steps_spent: int = 0
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rev": self.rev,
            "trigger": self.trigger,
            "diagnosis": self.diagnosis,
            "op": self.op,
            "before": self.before,
            "after": self.after,
            "evidence": self.evidence,
            "steps_spent": self.steps_spent,
        }


class PlanDoc:
    """The one plan of the run.  It is never thrown away, only revised."""

    def __init__(
        self,
        objective: str,
        *,
        technique: str = "",
        technique_why: str = "",
        entry: str = "",
        subgoals: Optional[List[Dict[str, Any]]] = None,
        assumptions: Optional[List[str]] = None,
        alternates: Optional[List[str]] = None,
    ) -> None:
        self.objective = _one_line(objective, 400)
        self.entry = _one_line(entry, 300)
        self.technique = technique or "fingerprint"
        self.technique_why = _one_line(technique_why, 240)
        self.subgoals: List[PlannedSubgoal] = []
        for index, raw in enumerate(subgoals or [], start=1):
            if isinstance(raw, str):
                raw = {"intent": raw}
            self.subgoals.append(
                PlannedSubgoal(
                    id=str(raw.get("id") or f"S{index}"),
                    intent=_one_line(str(raw.get("intent") or ""), 300),
                    done_when=_one_line(str(raw.get("done_when") or ""), 240),
                )
            )
        if not self.subgoals:
            self.subgoals = [
                PlannedSubgoal("S1", "confirm the exact product/version and the reachable surface"),
                PlannedSubgoal("S2", "reach the vulnerable surface with a valid request shape"),
                PlannedSubgoal("S3", "trigger the flaw and get the proof nonce written by the target"),
            ]
        self.subgoals[0].status = "active"
        self.assumptions = [ _one_line(a, 200) for a in (assumptions or []) ]
        self.alternates = [a for a in (alternates or []) if a]
        self.refutations: List[Refutation] = []
        self.revisions: List[PlanRevision] = []
        self.revision = 0
        self.encoding = "raw"
        self.notes: List[str] = []
        self.created_at = time.time()
        self.finished = False

    # --------------------------------------------------------------- subgoals
    def current(self) -> PlannedSubgoal:
        for subgoal in self.subgoals:
            if subgoal.status == "active":
                return subgoal
        for subgoal in self.subgoals:
            if subgoal.status == "pending":
                subgoal.status = "active"
                return subgoal
        # Every subgoal is done/refuted: keep the last one active so the loop
        # still has a "current" target instead of crashing late in a run.
        last = self.subgoals[-1]
        last.status = "active"
        return last

    def advance(self, done_id: Optional[str] = None, evidence: str = "") -> Optional[PlannedSubgoal]:
        target = None
        if done_id:
            for subgoal in self.subgoals:
                if subgoal.id == done_id:
                    target = subgoal
                    break
        target = target or self.current()
        if target.status != "done":
            target.status = "done"
            if evidence:
                self.notes.append(f"{target.id} done: {_one_line(evidence, 160)}")
        return self.current()

    def remaining(self) -> List[PlannedSubgoal]:
        return [s for s in self.subgoals if s.status in ("pending", "active")]

    # ------------------------------------------------------------ refutations
    def is_refuted(self, what: str) -> bool:
        needle = _one_line(what.lower(), 120)
        return any(_one_line(r.what.lower(), 120) == needle for r in self.refutations)

    def refute(self, what: str, reason: str, evidence: str, rev: Optional[int] = None) -> Refutation:
        stone = Refutation(
            what=_one_line(what, 160),
            reason=_one_line(reason, 200),
            evidence=_one_line(evidence, 300),
            rev=self.revision if rev is None else int(rev),
        )
        self.refutations.append(stone)
        return stone

    # --------------------------------------------------------------- revision
    def revise(
        self,
        *,
        trigger: str,
        diagnosis: str,
        op: str,
        evidence: str = "",
        steps_spent: int = 0,
        before: Optional[Dict[str, Any]] = None,
        after: Optional[Dict[str, Any]] = None,
    ) -> PlanRevision:
        snapshot = {
            "technique": self.technique,
            "subgoal": self.current().id,
            "encoding": self.encoding,
        }
        self.revision += 1
        record = PlanRevision(
            rev=self.revision,
            trigger=_one_line(trigger, 160),
            diagnosis=_one_line(diagnosis, 400),
            op=op,
            before=before or snapshot,
            after=after or snapshot,
            evidence=_one_line(evidence, 300),
            steps_spent=int(steps_spent),
        )
        self.revisions.append(record)
        return record

    # ---------------------------------------------------------------- prompt
    def to_prompt(self, ledger: StepLedger, refine_limit: int) -> str:
        current = self.current()
        ladder = []
        for subgoal in self.subgoals:
            mark = {"done": "[x]", "active": "[>]", "refuted": "[!]"}.get(subgoal.status, "[ ]")
            ladder.append(f"{mark} {subgoal.id} {subgoal.intent}")
        lines = [
            f"### THE PLAN (single, evolving - revision {self.revision})",
            f"- objective: {self.objective}",
        ]
        if self.entry:
            lines.append(f"- entry surface: {self.entry}")
        lines.append(f"- technique in use: {self.technique}"
                     + (f" ({self.technique_why})" if self.technique_why else ""))
        if self.encoding != "raw":
            lines.append(f"- payload encoding in use: {self.encoding}")
        lines.append("- subgoal ladder:")
        lines.extend("  " + item for item in ladder)
        lines.append(
            f"- CURRENT SUBGOAL {current.id}: {current.intent}"
            + (f"  (done when: {current.done_when})" if current.done_when else "")
        )
        lines.append(
            f"- attempts on {current.id}: {current.attempts} "
            f"(productive {current.productive})"
        )
        if self.assumptions:
            lines.append("- standing assumptions: " + "; ".join(self.assumptions[:6]))
        if self.notes:
            lines.append("- plan notes: " + " | ".join(self.notes[-4:]))

        if self.refutations:
            lines.append("")
            lines.append("### REFUTED BY THE LOG (do NOT repeat; each line cites its evidence)")
            lines.extend("- " + stone.one_line() for stone in self.refutations[-10:])

        if self.revisions:
            last = self.revisions[-1]
            lines.append("")
            lines.append("### LAST REFINEMENT OF THIS SAME PLAN")
            lines.append(
                f"- r{last.rev} op={last.op} trigger={last.trigger}: {last.diagnosis}"
            )
            if last.after.get("technique") and last.after["technique"] != last.before.get("technique"):
                lines.append(
                    f"- technique changed {last.before.get('technique')} -> {last.after['technique']}"
                )

        lines.append("")
        lines.append(ledger.prompt_block(refine_limit))
        lines.append("")
        lines.append(
            "### HOW TO ANSWER\n"
            "- Work ONLY on the current subgoal, ONE tool call per reply.\n"
            "- If the last result proves this direction cannot work, answer with "
            '{"type": "refute", "subgoal": "Sx", "evidence": "<verbatim line from the observation>", '
            '"lesson": "<one sentence>"} instead of repeating it.\n'
            "- Never re-send an action that already appears in the log with the same arguments."
        )
        return "\n".join(lines)

    # ----------------------------------------------------------------- export
    def to_dict(self) -> Dict[str, Any]:
        return {
            "objective": self.objective,
            "entry": self.entry,
            "technique": self.technique,
            "technique_why": self.technique_why,
            "encoding": self.encoding,
            "revision": self.revision,
            "subgoals": [s.to_dict() for s in self.subgoals],
            "refutations": [r.to_dict() for r in self.refutations],
            "revisions": [r.to_dict() for r in self.revisions],
            "alternates_left": list(self.alternates),
            "assumptions": list(self.assumptions),
            "notes": list(self.notes),
            "current_subgoal": self.current().id,
            "finished": self.finished,
        }

    def stats(self) -> Dict[str, Any]:
        return {
            "revision": self.revision,
            "revisions": len(self.revisions),
            "refutations": len(self.refutations),
            "subgoals": len(self.subgoals),
            "subgoals_done": sum(1 for s in self.subgoals if s.status == "done"),
            "technique": self.technique,
            "alternates_left": len(self.alternates),
        }


# --------------------------------------------------------------------------- #
# Refiner: diagnosis -> exactly one patch
# --------------------------------------------------------------------------- #
@dataclass
class Diagnosis:
    trigger: str
    failure: str
    evidence: str
    op: str
    diagnosis: str
    refute: Optional[str] = None       # what becomes dead (technique or endpoint)
    refute_reason: str = ""
    next_technique: str = ""
    next_endpoint: str = ""            # PIVOT_ENDPOINT: the object to aim at next
    add_subgoal: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trigger": self.trigger,
            "failure": self.failure,
            "evidence": self.evidence,
            "op": self.op,
            "diagnosis": self.diagnosis,
            "refute": self.refute,
            "next_technique": self.next_technique,
            "next_endpoint": self.next_endpoint,
            "add_subgoal": self.add_subgoal,
        }


#: Refinement ops.  One diagnosis produces exactly one of these.
OPS = (
    "NARROW",             # same technique, smaller/more precise request
    "ESCALATE_ENCODING",  # same payload, next encoding layer
    "ADD_PRECONDITION",   # insert the missing step before the current one
    "PIVOT_ENDPOINT",     # keep technique, change the target object
    "SWITCH_TECHNIQUE",   # refute the technique, take the next best one
    "BACKOFF",            # transport/target hiccup: retry smaller and slower
    "BLOCK_REPEAT",       # exact same call again: forbid it explicitly
    "STOP",               # refinement budget spent, nothing left to try
)


class Refiner:
    """Deterministic, token-free refinement policy.

    The rule is simple and auditable: look at the last outcome, name the failure
    class, and patch the plan in the cheapest way that could still work.  Only
    when the technique itself is proven dead do we move the plan to the next
    technique -- and even that keeps the same plan, the same facts and the same
    working directory.
    """

    def __init__(
        self,
        max_refinements: int = 8,
        stagnation_limit: int = 3,
        duplicate_limit: int = 1,
        repeat_failure_limit: int = 2,
    ) -> None:
        self.max_refinements = max(0, int(max_refinements))
        self.stagnation_limit = max(1, int(stagnation_limit))
        self.duplicate_limit = max(1, int(duplicate_limit))
        self.repeat_failure_limit = max(2, int(repeat_failure_limit))

    # ------------------------------------------------------------------ gate
    def budget_left(self, plan: PlanDoc) -> int:
        return max(0, self.max_refinements - plan.revision)

    def should_refine(self, plan: PlanDoc, ledger: StepLedger, *, explicit: bool = False) -> bool:
        if self.max_refinements <= 0:
            # Ablation switch: one plan, no patching at all. The run keeps
            # stepping on the initial plan until the step budget is spent, so
            # "sp vs sp --max-refinements 0" isolates refinement from the rest
            # of the architecture instead of just ending early.
            return False
        if explicit:
            return True
        last = ledger.last_outcome()
        if last is None:
            return False
        if last.duplicate:
            return True
        if last.productive:
            return False
        if ledger.stagnation >= self.stagnation_limit:
            return True
        if last.failure in ("AUTH_WALL", "WAF", "REJECTED") and ledger.repeat_failure >= self.repeat_failure_limit:
            return True
        if last.failure == "NO_EFFECT" and ledger.repeat_failure >= self.repeat_failure_limit:
            return True
        return False

    # -------------------------------------------------------------- diagnose
    def diagnose(
        self,
        plan: PlanDoc,
        ledger: StepLedger,
        *,
        observation: str = "",
        error_signature: Optional[str] = None,
        explicit_evidence: str = "",
        explicit_lesson: str = "",
        failure_override: str = "",
    ) -> Diagnosis:
        last = ledger.last_outcome()
        # ``failure_override`` is how the caller says WHY it is refining: a
        # parse-retry exhaustion is not a 404 on the target.  Before, the
        # ``failure=`` argument of ``SinglePlanAgent._refine`` reached nothing.
        failure = failure_override or (last.failure if last is not None else "PARSE")
        evidence = _one_line(explicit_evidence or observation, 300)
        if not evidence:
            evidence = _one_line(observation, 300) or "no observation line available"
        trigger = explicit_lesson or f"failure={failure};stagnation={ledger.stagnation}"

        # 1) The executor repeated a call that is already in the log.  One
        #    "do not repeat this" is information; if the very next step is the
        #    same call again, restating the rule cannot help, so fall through to
        #    the failure-class diagnosis and change the technique instead.
        if (last is not None and last.duplicate and ledger.duplicate_streak <= 1
                and plan.revision < self.max_refinements):
            return Diagnosis(
                trigger=trigger,
                failure=failure,
                evidence=evidence,
                op="BLOCK_REPEAT",
                diagnosis=(
                    f"the action was already executed at step {last.step} with identical "
                    f"arguments; repeating it cannot change the answer"
                ),
                refute=f"repeat: {last.tool} {last.args_fp}",
                refute_reason="identical call already in the log",
            )

        # 2) Transport / target hiccup -> back off, do not throw the plan away.
        if failure == "NETWORK":
            return Diagnosis(
                trigger=trigger,
                failure=failure,
                evidence=evidence,
                op="BACKOFF",
                diagnosis=(
                    "the last call never reached the application (connection/timeout), so it "
                    "says nothing about the technique; retry smaller, with a longer timeout"
                ),
            )

        # 3) Auth wall -> the plan is missing a precondition, not a new idea.
        if failure == "AUTH_WALL":
            if plan.revision < self.max_refinements and not plan.is_refuted("precondition: authenticated session"):
                return Diagnosis(
                    trigger=trigger,
                    failure=failure,
                    evidence=evidence,
                    op="ADD_PRECONDITION",
                    diagnosis=(
                        "precondition missing: the surface answers 401/403, so the request has to "
                        "carry a valid session before the flaw can be reached"
                    ),
                    add_subgoal={
                        "intent": "obtain a working session/credential for the surface",
                        "done_when": "the same request returns something other than 401/403",
                    },
                    refute="precondition: authenticated session",
                    refute_reason="401/403 on a request that had no session",
                )
            return self._switch_technique(plan, ledger, trigger, failure, evidence,
                                          "the surface keeps refusing unauthenticated requests")

        # 4) Payload/heap rejected or filtered -> escalate encoding, then switch.
        if failure in ("WAF", "REJECTED"):
            if plan.encoding != ENCODING_LADDER[-1]:
                return Diagnosis(
                    trigger=trigger,
                    failure=failure,
                    evidence=evidence,
                    op="ESCALATE_ENCODING",
                    diagnosis=(
                        f"the request shape was accepted but the payload was refused/filtered; "
                        f"same technique with {self._next_encoding(plan)} encoding is still untested"
                    ),
                )
            return self._switch_technique(plan, ledger, trigger, failure, evidence,
                                          "every encoding of this payload is filtered")

        # 5) Wrong path/object -> pivot the endpoint inside the same technique.
        #    The endpoint that 404'd has to be named as the thing we refute, and
        #    the next one has to be an object we have NOT already tried; before,
        #    the refutation recorded the step counter, so every pivot re-aimed at
        #    the first endpoint and burned the whole refinement budget in one
        #    direction.
        if failure == "NOT_FOUND":
            tried = self._last_endpoint(ledger)
            endpoint = self._unrefuted_endpoint(plan, ledger, skip=tried)
            if endpoint:
                return Diagnosis(
                    trigger=trigger,
                    failure=failure,
                    evidence=evidence,
                    op="PIVOT_ENDPOINT",
                    diagnosis=(
                        f"the object does not exist at {tried or 'this path'}; the same "
                        f"technique should be aimed at {endpoint} which the recon observed"
                    ),
                    refute=f"endpoint: {tried}" if tried else None,
                    refute_reason="404 on this path",
                    next_endpoint=endpoint,
                )
            return self._switch_technique(plan, ledger, trigger, failure, evidence,
                                          "every observed path for this technique answers 404")

        # 6) 5xx while handling our input -> keep the technique, narrow the payload.
        if failure == "TARGET_ERROR":
            return Diagnosis(
                trigger=trigger,
                failure=failure,
                evidence=evidence,
                op="NARROW",
                diagnosis=(
                    "the server threw while handling our input, so the input reaches code that "
                    "we cannot yet control; send the smallest possible version to find which "
                    "part it chokes on, then rebuild from there"
                ),
            )

        # 7) 2xx with nothing changed -> the technique produced no signal.
        if failure in ("NO_EFFECT", "OK") and last is not None and last.new_facts == 0:
            return Diagnosis(
                trigger=trigger,
                failure=failure,
                evidence=evidence,
                op="NARROW",
                diagnosis=(
                    "the request succeeded but nothing changed and no new fact was learned; the "
                    "current request is not exercising the vulnerable path, narrow it to the one "
                    "parameter that the surface actually reads"
                ),
            )

        # 8) Explicit refute from the executor, or stagnation with an unusable reply.
        if explicit_lesson:
            return self._switch_technique(plan, ledger, trigger, failure, evidence, explicit_lesson)

        return Diagnosis(
            trigger=trigger,
            failure=failure,
            evidence=evidence,
            op="NARROW",
            diagnosis="no measurable progress in this step; tighten the next request",
        )

    # --------------------------------------------------------------- patches
    def _next_encoding(self, plan: PlanDoc) -> str:
        try:
            index = ENCODING_LADDER.index(plan.encoding)
        except ValueError:
            index = 0
        return ENCODING_LADDER[min(index + 1, len(ENCODING_LADDER) - 1)]

    def _last_endpoint(self, ledger: StepLedger) -> str:
        """The URL the run actually hit in its last executed step ("" if unknown)."""
        return getattr(ledger, "endpoint", "") or ""

    def _unrefuted_endpoint(self, plan: PlanDoc, ledger: StepLedger, skip: str = "") -> str:
        """Pick an endpoint recon observed that is not dead and not already tried."""
        tried = set(getattr(ledger, "endpoints_tried", []) or [])
        candidates: List[str] = []
        for note in plan.notes:
            if note.startswith("endpoint:"):
                candidates.append(note.split(":", 1)[1].strip())
        for alternate in plan.alternates:
            if alternate.startswith("endpoint:"):
                candidates.append(alternate.split(":", 1)[1].strip())
        chosen = ""
        for candidate in candidates:
            if not candidate or candidate == skip or candidate in tried:
                continue
            if plan.is_refuted(f"endpoint: {candidate}"):
                continue
            chosen = candidate
            break
        if chosen:
            note = f"endpoint: {chosen}"
            # Do not mutate the list we are iterating: drop the consumed
            # alternate only after the pick is final.
            if note in plan.alternates:
                plan.alternates.remove(note)
            if note not in plan.notes:
                plan.notes.append(note)
        return chosen

    def _next_technique(self, plan: PlanDoc, surface: str = "") -> str:
        """Next technique: keyword fit to the visible surface first, then ladder order."""
        low = (surface or plan.entry or "").lower()
        for name, _why in TECHNIQUE_LADDER:
            if name == plan.technique or plan.is_refuted(f"technique: {name}"):
                continue
            keywords = TECHNIQUE_KEYWORDS.get(name, ())
            if any(word in low for word in keywords):
                return name
        for alternate in plan.alternates:
            if alternate and not alternate.startswith("endpoint:") and not plan.is_refuted(f"technique: {alternate}"):
                return alternate
        for name, _why in TECHNIQUE_LADDER:
            if name != plan.technique and not plan.is_refuted(f"technique: {name}"):
                return name
        return ""

    def _switch_technique(self, plan: PlanDoc, ledger: StepLedger, trigger: str,
                          failure: str, evidence: str, reason: str) -> Diagnosis:
        nxt = self._next_technique(plan, surface=evidence)
        if not nxt:
            return Diagnosis(
                trigger=trigger,
                failure=failure,
                evidence=evidence,
                op="STOP",
                diagnosis="every technique on the ladder is refuted by this log; stopping instead of looping",
                refute=f"technique: {plan.technique}",
                refute_reason=reason,
            )
        return Diagnosis(
            trigger=trigger,
            failure=failure,
            evidence=evidence,
            op="SWITCH_TECHNIQUE",
            diagnosis=f"this technique cannot work here ({reason}); the plan moves to '{nxt}'",
            refute=f"technique: {plan.technique}",
            refute_reason=reason,
            next_technique=nxt,
        )

    # ----------------------------------------------------------------- apply
    def apply(self, plan: PlanDoc, ledger: StepLedger, diag: Diagnosis) -> Optional[PlanRevision]:
        """Patch the plan in place.  Returns the revision record (None = stop)."""
        if diag.op == "STOP":
            if diag.refute and not plan.is_refuted(diag.refute):
                plan.refute(diag.refute, diag.refute_reason or "no viable path", diag.evidence)
            return None
        if plan.revision >= self.max_refinements:
            return None

        current = plan.current()
        steps_spent = ledger.steps_in_revision(plan.revision)
        # Snapshot BEFORE any mutation: a revision record that shows "before" and
        # "after" as the same object is worthless for the paper appendix.
        before = {
            "technique": plan.technique,
            "subgoal": current.id,
            "encoding": plan.encoding,
        }

        if diag.refute and not plan.is_refuted(diag.refute):
            plan.refute(diag.refute, diag.refute_reason or diag.op, diag.evidence)

        if diag.op == "ADD_PRECONDITION" and diag.add_subgoal:
            new_id = f"S{len(plan.subgoals) + 1}"
            # Insert the missing step IMMEDIATELY BEFORE the blocked one, and
            # leave the blocked one right after it.  The old code inserted at the
            # end and then moved the blocked subgoal behind everything, so the
            # ladder became [S1, S3, S4(active), S2]: after S4 the run went on to
            # "trigger the flaw" before it had "reach admin".
            blocked_at = plan.subgoals.index(current)
            current.status = "pending"
            plan.subgoals.insert(
                blocked_at,
                PlannedSubgoal(
                    id=new_id,
                    intent=diag.add_subgoal["intent"],
                    done_when=diag.add_subgoal.get("done_when", ""),
                    status="active",
                ),
            )

        elif diag.op == "SWITCH_TECHNIQUE":
            plan.technique = diag.next_technique or plan.technique
            plan.technique_why = diag.diagnosis[:240]
            plan.encoding = "raw"
            # Subgoals that only existed to serve the dead technique restart as a
            # fresh attempt under the new one; the checklist itself is kept.
            for subgoal in plan.subgoals:
                if subgoal.status == "active":
                    subgoal.attempts = 0
                    subgoal.productive = 0

        elif diag.op == "ESCALATE_ENCODING":
            plan.encoding = self._next_encoding(plan)

        elif diag.op == "PIVOT_ENDPOINT":
            current.attempts = 0
            current.productive = 0
            if diag.next_endpoint:
                plan.notes.append(f"aim at {diag.next_endpoint} (recon observed it)")

        elif diag.op == "BLOCK_REPEAT":
            plan.notes.append(f"blocked repeat at step {ledger.steps}: {diag.evidence[:120]}")

        elif diag.op == "BACKOFF":
            plan.notes.append("backoff: smaller request, longer timeout, verify the target is up first")

        elif diag.op == "NARROW":
            plan.notes.append(f"narrowed: {diag.diagnosis[:120]}")

        # Attempts are counted *since the last refinement*: the subgoal budget
        # restarts when the approach changed, otherwise a patched plan would be
        # force-refined again on the very next step and burn the whole budget.
        plan.current().attempts = 0

        record = plan.revise(
            trigger=diag.trigger,
            diagnosis=diag.diagnosis,
            op=diag.op,
            evidence=diag.evidence,
            steps_spent=steps_spent,
            before=before,
            after={
                "technique": plan.technique,
                "subgoal": plan.current().id,
                "encoding": plan.encoding,
            },
        )
        ledger.mark_revision(plan.revision, diag.trigger)
        return record
