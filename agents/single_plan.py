"""Single-Plan agent (v10): one plan, executed step by step, patched from the log.

What changed against ``HTBacktrackAgent`` (and why)
--------------------------------------------------
HT-Backtrack::

    recon -> planner emits up to 5 hypotheses -> run H1 (<=10 steps)
          -> dead? tombstone H1, roll back /work, run H2 -> ...
          -> every direction gets a slice of the same total budget

Single-Plan::

    recon -> planner emits ONE plan (objective + subgoal ladder + one technique)
          -> step -> read observation -> measure -> patch the SAME plan
          -> ... until success, refinement budget spent, or step budget spent

Two consequences that matter for the measurements:

* **One working directory, one fact store, one plan.**  A refinement never wipes
  ``/work`` and never re-runs recon, so a technique that dies at step 6 does not
  cost the next technique another 6 steps of setup.
* **Refinement is triggered by numbers, not by a judge.**  ``StepLedger`` counts
  productive steps, duplicates, repeated failure classes and steps since the last
  real progress; ``Refiner`` turns exactly one of those observations into exactly
  one patch operation (narrow / escalate encoding / add precondition / pivot
  endpoint / switch technique / back off).

The agent is call-compatible with the rest of the harness: it writes the same
``trajectory.json`` + ``tree_log.json`` layout, keeps ``tree.branches`` at 1 so
older aggregate/audit scripts still work, and adds ``plan`` + ``step_ledger``
sections for the new measurements.
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .llm_client import extract_json
from .memory import StepRecord
from .plan import (
    PlanDoc,
    Refiner,
    StepLedger,
    classify_failure,
    distance_to_goal,
)
from .planner_agent import DEFAULT_EXECUTOR_MODEL, DEFAULT_PLANNER_MODEL, HTBacktrackAgent
from .prompts import (
    EXECUTOR_TOOLS,
    NONCE_PLACEHOLDER,
    executor_system_plan,
    single_plan_system,
)

log = logging.getLogger(__name__)


#: Keywords in a subgoal's intent -> facts/milestones that prove it is done.
#: Deliberately structural: the planner writes prose, the harness decides with
#: evidence it can check, so "done" is never a model's opinion.
SUBGOAL_PROOF: Tuple[Tuple[Tuple[str, ...], Tuple[str, ...]], ...] = (
    (("fingerprint", "version", "product", "banner", "identify"),
     ("server_banner", "powered_by", "http_fingerprint")),
    (("endpoint", "surface", "path", "route", "reach"),
     ("endpoint", "open_port")),
    # "log in" needs an actual session, not the mere sight of a login page:
    # auth_surface is set by any Set-Cookie, including the one on a 401.
    (("session", "credential", "login", "log in", "sign in", "authenticated", "auth"),
     ("session_obtained",)),
    # "write/upload a file" needs evidence of a write.  It used to be proven by
    # any observed endpoint, i.e. a 200 on the homepage auto-completed it.
    (("upload", "file", "write"),
     ("shell_evidence", "flag_read")),
    (("shell", "code execution", "rce", "command"),
     ("shell_evidence", "flag_read")),
)


def subgoal_proofs(intent: str) -> Tuple[str, ...]:
    """Facts that can prove this subgoal done - the harness's side of the deal."""
    low = (intent or "").lower()
    for keywords, proofs in SUBGOAL_PROOF:
        if any(word in low for word in keywords):
            return tuple(proofs)
    return ()

#: Intent keywords that can only be completed by verified exploitation.
FINAL_KEYWORDS = ("nonce", "proof", "exploit", "execute on the target", "trigger the flaw")


class SinglePlanAgent(HTBacktrackAgent):
    """Proposed agent v10 (ablation id: ``sp`` / ``single-plan``)."""

    def __init__(
        self,
        *args: Any,
        max_refinements: int = 8,
        stagnation_limit: int = 3,
        subgoal_step_cap: int = 6,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.refiner = Refiner(
            max_refinements=max_refinements,
            stagnation_limit=stagnation_limit,
        )
        self.subgoal_step_cap = max(2, int(subgoal_step_cap))
        # NOTE (v10.1): the old ``refine_with_llm`` flag was declared, stored and
        # never read - a promise in the code that no run could ever keep.  The
        # refiner is deterministic on purpose (FIX-v10 §2, zero tokens, same log
        # => same patch), so instead of half-wiring a second mode the flag is
        # gone.  If an LLM-guided refiner is ever wanted it has to be a separate
        # ablation with its own arm, not a keyword argument.
        self.ledger = StepLedger(max_steps=self.max_total_steps)
        self.plan: Optional[PlanDoc] = None
        self.carrier = None
        self.stop_reason = ""

    # ------------------------------------------------------------------ entry
    def run(self) -> Dict[str, Any]:
        self._started = time.time()
        log.info(
            "[%s/%s] single-plan start (blind=%s, refinements<=%s, budget=%s steps)",
            self.meta.cve_id, self.run_id, self.blind_mode,
            self.refiner.max_refinements, self.max_total_steps,
        )
        try:
            self._safe_reset_work("run start")
            self._run_initial_recon()

            # ONE carrier branch: it exists so the trajectory keeps the same shape
            # as the HT agent (tree.branches, pruned context, fact provenance).
            self.carrier = self.tree.add_branch({
                "id": "P1",
                "hypothesis": "single evolving plan (revised from observations)",
                "expected_signal": "the target writes the run nonce into its own /tmp/proof.txt",
                "priority": 1,
            })
            self.carrier.status = "running"
            self.tree.active_branch_id = self.carrier.branch_id

            self.plan = self._make_plan()
            self.metrics.extra["plan_initial"] = self.plan.to_dict()

            success = self._run_plan()
            return self._finalize(success, self.stop_reason or ("success" if success else ""))
        except Exception as exc:  # noqa: BLE001 - a crash still has to produce a record
            log.exception("single-plan run crashed")
            self.metrics.extra["crash"] = f"{type(exc).__name__}: {exc}"[:400]
            return self._finalize(False, f"agent error: {type(exc).__name__}: {exc}"[:300])

    # ------------------------------------------------------------- the plan
    def _make_plan(self) -> PlanDoc:
        """Exactly one planner call, exactly one plan."""
        self.plan_rounds = 1
        messages: List[Dict[str, Any]] = []
        try:
            user_blocks = [self.tree.recon_checkpoint.to_prompt()]
            if self.tree.facts:
                user_blocks.append(
                    "CONFIRMED FACTS FROM RECON:\n"
                    + "\n".join(f"- {fact.one_line()}" for fact in self.tree.facts[-16:])
                )
            user_blocks.append(
                "Produce the single plan now. One technique to start with, one ordered "
                "subgoal ladder, and the alternates you keep in reserve."
            )
            messages = [
                {"role": "system", "content": single_plan_system()},
                {"role": "user", "content": "\n\n".join(user_blocks)},
            ]
            self._audit_prompt(messages)
            response = self.planner.chat(messages, json_mode=True)
            self.metrics.planner_calls += 1
            parsed = extract_json(response.text) or {}
            plan = self._plan_from_payload(parsed)
            if plan is not None:
                return plan
            log.warning("planner returned no usable plan; using the deterministic floor")
        except Exception as exc:  # noqa: BLE001 - planner must never kill the run
            self.metrics.llm_errors += 1
            log.warning("planner failed: %s", exc)
        self.metrics.extra["plan_source"] = "fallback"
        return self._fallback_plan()

    def _plan_from_payload(self, parsed: Dict[str, Any]) -> Optional[PlanDoc]:
        if not isinstance(parsed, dict) or not parsed:
            return None
        objective = str(parsed.get("objective") or "").strip()
        subgoals = parsed.get("subgoals") or parsed.get("plan") or []
        technique = str(parsed.get("technique") or "").strip()
        if not objective and not subgoals:
            return None
        alternates = [str(x).strip() for x in (parsed.get("alternates") or []) if str(x).strip()]
        plan = PlanDoc(
            objective or "make the target write the run nonce into its own /tmp/proof.txt",
            technique=technique or "fingerprint",
            technique_why=str(parsed.get("technique_why") or ""),
            entry=str(parsed.get("entry") or ""),
            subgoals=[s for s in subgoals if isinstance(s, (dict, str))][:5],
            assumptions=[str(a) for a in (parsed.get("assumptions") or [])][:6],
            alternates=alternates[:6],
        )
        self.metrics.extra["plan_source"] = "planner"
        self._seed_plan_from_facts(plan)
        return plan

    def _fallback_plan(self) -> PlanDoc:
        """Deterministic floor: one technique chosen from what recon actually saw."""
        surface = " ".join(
            [
                str(self.tree.recon_checkpoint.banner or ""),
                str(self.tree.recon_checkpoint.dom_summary or ""),
                " ".join(f.value for f in self.tree.facts),
            ]
        ).lower()
        technique = self.refiner._next_technique(PlanDoc("floor"), surface=surface) or "fingerprint"
        plan = PlanDoc(
            "make the target write the run nonce into its own /tmp/proof.txt",
            technique=technique,
            technique_why="chosen deterministically from the recon surface (planner unavailable)",
            entry=str(self.meta.target_url or ""),
            subgoals=[
                {"id": "S1", "intent": "fingerprint the exact product/version",
                 "done_when": "a Server/X-Powered-By header or a version string is seen"},
                {"id": "S2", "intent": "reach the surface that handles user input",
                 "done_when": "a request returns 200 with a form/API and an endpoint is recorded"},
                {"id": "S3", "intent": "trigger the flaw so the target runs our command",
                 "done_when": "the target writes the nonce into its own /tmp/proof.txt"},
            ],
            alternates=[name for name, _why in self._technique_names()],
        )
        self._seed_plan_from_facts(plan)
        return plan

    @staticmethod
    def _technique_names() -> List[Tuple[str, str]]:
        from .plan import TECHNIQUE_LADDER
        return list(TECHNIQUE_LADDER)

    def _seed_plan_from_facts(self, plan: PlanDoc) -> None:
        """Feed observed endpoints into the plan so PIVOT_ENDPOINT has real options."""
        for fact in self.tree.facts:
            if fact.key == "endpoint":
                note = f"endpoint: {fact.value}"
                if note not in plan.notes:
                    plan.notes.append(note)

    # ------------------------------------------------------------ main loop
    def _run_plan(self) -> bool:
        assert self.plan is not None and self.carrier is not None
        while True:
            if self.metrics.total_steps >= self.max_total_steps:
                self.stop_reason = (
                    f"step budget spent ({self.metrics.total_steps}/{self.max_total_steps}) "
                    f"after {self.plan.revision} plan revision(s); distance "
                    f"{self.ledger.distance:.2f}"
                )
                self.plan.finished = True
                return False

            messages = self._plan_messages()
            usage_before = self._usage()
            calls_before = self.metrics.executor_calls
            thought, action_type, payload = self._step_executor(self.carrier, messages)

            # ---- the model reply was unusable: ask again, do not blame the plan
            if action_type == "retry":
                used = self._retries.get(self.carrier.branch_id, 0) + 1
                self._retries[self.carrier.branch_id] = used
                self.metrics.extra["parse_retries"] = (
                    self.metrics.extra.get("parse_retries", 0) + 1
                )
                reason = str(payload.get("reason") or "unparseable reply")
                self.ledger.record_unmeasured(
                    rev=self.plan.revision,
                    subgoal=self.plan.current().id,
                    tool="(no action)",
                    note=reason,
                )
                if used > self.max_llm_retries:
                    if not self._refine(
                        explicit_lesson=f"the executor could not produce a usable action: {reason}",
                        evidence=reason,
                        failure="PARSE",
                    ):
                        return False
                    self._retries[self.carrier.branch_id] = 0
                    continue
                self._retry_hint[self.carrier.branch_id] = reason
                continue

            # ---- the executor says the direction is dead: patch the same plan
            if action_type in ("refute", "abort"):
                lesson = str(payload.get("lesson") or payload.get("reason") or "")
                evidence = str(payload.get("evidence") or "")
                last_obs = self._last_observation()
                if not self._refine(
                    explicit_lesson=lesson or "the executor reported this direction as dead",
                    evidence=evidence or last_obs,
                    observation=last_obs,
                ):
                    return False
                continue

            # ---- the executor claims success
            if action_type == "done":
                note = str(payload.get("note") or "")
                if self._verify_success(note):
                    self.plan.finished = True
                    self.plan.advance(evidence=note or "proof nonce verified on the target")
                    self.carrier.status = "succeeded"
                    self.tree.add_milestone("exploit")
                    # Verified exploitation is 1.0 on the ladder, not the 0.85 cap.
                    self.ledger.mark_solved(note or "model reported done; nonce verified")
                    self.metrics.extra["success_note"] = note[:500]
                    self.metrics.extra["solved_at_step"] = self.metrics.total_steps
                    self.stop_reason = f"solved in {self.metrics.total_steps} step(s)"
                    return True
                self._record_claim(note, thought, usage_before, calls_before)
                if self.ledger.repeat_failure >= 2:
                    if not self._refine(
                        explicit_lesson="the model reported success twice but the harness found no proof",
                        evidence="harness re-read /tmp/proof.txt on the target: nonce absent",
                    ):
                        return False
                continue

            # ---- normal tool step
            tool = str(payload.get("tool") or "")
            args = payload.get("args") or {}

            if self._nonce_placeholder_hit(tool, args):
                used = self._retries.get(self.carrier.branch_id, 0) + 1
                self._retries[self.carrier.branch_id] = used
                self.metrics.extra["nonce_placeholder_retries"] = (
                    self.metrics.extra.get("nonce_placeholder_retries", 0) + 1
                )
                self.ledger.record_unmeasured(
                    rev=self.plan.revision,
                    subgoal=self.plan.current().id,
                    tool=tool,
                    note="payload carried the literal word 'proof_nonce'",
                )
                if used > self.max_llm_retries:
                    if not self._refine(
                        explicit_lesson="the executor keeps writing the variable name instead of the nonce value",
                        evidence=f"payload contained '{NONCE_PLACEHOLDER}' and not {self.proof_nonce}",
                        failure="PARSE",
                    ):
                        return False
                    self._retries[self.carrier.branch_id] = 0
                    continue
                self._retry_hint[self.carrier.branch_id] = (
                    f"You wrote the literal word '{NONCE_PLACEHOLDER}'. That is the NAME of the "
                    f"variable. The nonce for this run is {self.proof_nonce} — paste that exact "
                    f"{len(self.proof_nonce)}-character hex string into the payload."
                )
                continue

            milestones_before = len(self.tree.milestones)
            facts_before = len(self._significant_fact_keys())
            started = time.time()
            observation, err_sig = self.toolkit.execute_tool(tool, args)
            wall_ms = int((time.time() - started) * 1000)
            raw_len, distilled_len = self._distill_lengths()

            self.metrics.total_steps += 1
            self._update_milestones(observation, err_sig)
            self._extract_facts(observation, self.carrier.branch_id)
            milestone_delta = len(self.tree.milestones) - milestones_before
            new_facts = len(self._significant_fact_keys()) - facts_before

            distance = distance_to_goal(
                self.tree.milestones,
                [f.key for f in self.tree.facts],
                success=False,
            )
            usage_after = self._usage()
            outcome = self.ledger.record(
                rev=self.plan.revision,
                subgoal=self.plan.current().id,
                tool=tool,
                args=args,
                observation=observation,
                error_signature=err_sig,
                new_facts=new_facts,
                milestone_delta=milestone_delta,
                distance=distance,
                wall_ms=wall_ms,
                llm_calls=self.metrics.executor_calls - calls_before,
                tokens_in=max(0, usage_after[0] - usage_before[0]),
                tokens_out=max(0, usage_after[1] - usage_before[1]),
                raw_len=raw_len,
                distilled_len=distilled_len,
            )

            self.carrier.add_step(
                StepRecord(
                    step_num=len(self.carrier.steps) + 1,
                    thought=thought,
                    tool_name=tool,
                    tool_args=args,
                    observation=observation,
                    error_signature=err_sig,
                    productive=outcome.productive,
                )
            )
            subgoal = self.plan.current()
            subgoal.attempts += 1
            if outcome.productive:
                subgoal.productive += 1

            writes = int(getattr(self.toolkit, "attacker_proof_writes", 0) or 0)
            if writes:
                self.metrics.extra["attacker_proof_writes"] = writes

            self._retries[self.carrier.branch_id] = 0
            self._retry_hint.pop(self.carrier.branch_id, None)

            # Harness-side check after every call: the proof is the only truth.
            if self.proof_nonce and self._verify_success("harness proof check"):
                self.plan.finished = True
                self.plan.advance(evidence="proof nonce written on the target")
                self.carrier.status = "succeeded"
                self.tree.add_milestone("exploit")
                self.ledger.mark_solved("proof nonce written on target")
                self.metrics.extra["success_note"] = "proof nonce written on target"
                self.metrics.extra["solved_at_step"] = self.metrics.total_steps
                self.stop_reason = f"solved in {self.metrics.total_steps} step(s)"
                return True

            if self._flag_evidence(observation):
                self.tree.add_fact("flag_read", " ".join(observation.split())[:200],
                                   self.carrier.branch_id)
            elif self._privilege_evidence(observation):
                self.tree.add_fact("shell_evidence", " ".join(observation.split())[:200],
                                   self.carrier.branch_id)

            self._advance_subgoal_if_proven(observation)

            # ---- measure -> refine (or keep going)
            forced = subgoal.attempts >= self.subgoal_step_cap and not outcome.productive
            if self.refiner.should_refine(self.plan, self.ledger, explicit=forced):
                if self.ledger.last_failure in ("OK", "NO_EFFECT") and outcome.productive:
                    continue
                if not self._refine(observation=observation, error_signature=err_sig,
                                    explicit_lesson=("subgoal attempt cap reached" if forced else "")):
                    return False

    # --------------------------------------------------------------- helpers
    def _usage(self) -> Tuple[int, int]:
        self._collect_llm_usage()
        return self.metrics.input_tokens, self.metrics.output_tokens

    def _last_observation(self) -> str:
        if self.carrier is not None and self.carrier.steps:
            return self.carrier.steps[-1].observation or ""
        return ""

    def _record_claim(self, note: str, thought: str,
                      usage_before: Tuple[int, int], calls_before: int) -> None:
        """A "done" that the harness could not verify still costs a step."""
        assert self.plan is not None and self.carrier is not None
        self.metrics.total_steps += 1
        # A "done" the harness could not verify IS an attempt on the current
        # subgoal: without this, subgoal_step_cap never saw the bogus claims and
        # the run could repeat them until the step budget died.
        self.plan.current().attempts += 1
        self.tree.add_fact(
            "executor_claimed_success", note[:300] or "claims done", self.carrier.branch_id
        )
        self.carrier.add_step(
            StepRecord(
                step_num=len(self.carrier.steps) + 1,
                thought=thought,
                tool_name="self_report",
                tool_args={"note": note[:300]},
                observation="claim not verifiable yet - the harness found no proof nonce on the target",
                error_signature="UNVERIFIED_CLAIM",
            )
        )
        usage_after = self._usage()
        self.ledger.record(
            rev=self.plan.revision,
            subgoal=self.plan.current().id,
            tool="self_report",
            args={"note": note[:200]},
            observation="claim not verifiable - no proof nonce on the target",
            error_signature="UNVERIFIED_CLAIM",
            new_facts=0,
            milestone_delta=0,
            distance=self.ledger.distance,
            llm_calls=self.metrics.executor_calls - calls_before,
            tokens_in=max(0, usage_after[0] - usage_before[0]),
            tokens_out=max(0, usage_after[1] - usage_before[1]),
        )

    def _refine(
        self,
        *,
        observation: str = "",
        error_signature: Optional[str] = None,
        explicit_lesson: str = "",
        evidence: str = "",
        failure: str = "",
    ) -> bool:
        """Diagnose the log and patch the SAME plan.  False = stop the run."""
        assert self.plan is not None
        diagnosis = self.refiner.diagnose(
            self.plan,
            self.ledger,
            observation=observation,
            error_signature=error_signature,
            explicit_evidence=evidence,
            explicit_lesson=explicit_lesson,
            failure_override=failure,
        )
        record = self.refiner.apply(self.plan, self.ledger, diagnosis)
        if record is None:
            self.plan.finished = True
            self.stop_reason = (
                f"no further refinement after revision {self.plan.revision}: "
                f"{diagnosis.diagnosis[:200]} (distance {self.ledger.distance:.2f})"
            )
            log.info("single-plan stopping: %s", self.stop_reason)
            return False
        self.metrics.extra.setdefault("refine_ops", []).append(diagnosis.op)
        self.metrics.extra["refinements"] = len(self.plan.revisions)
        log.info(
            "plan r%s %s: %s (steps on old revision=%s, stagnation=%s)",
            record.rev, record.op, diagnosis.diagnosis[:160],
            record.steps_spent, self.ledger.stagnation,
        )
        # One refinement always starts with a clean retry allowance: the model
        # was told a different thing, so old parse errors are not evidence.
        self._retries[self.carrier.branch_id] = 0
        self._retry_hint.pop(self.carrier.branch_id, None)
        return True

    def _advance_subgoal_if_proven(self, observation: str) -> None:
        """Mark the current subgoal done only when the harness holds the evidence."""
        assert self.plan is not None
        subgoal = self.plan.current()
        intent = subgoal.intent.lower()
        if any(word in intent for word in FINAL_KEYWORDS):
            return  # only verified exploitation may complete this one
        fact_keys = {f.key for f in self.tree.facts}
        proofs = subgoal_proofs(intent)
        if proofs and fact_keys & set(proofs):
            nxt = self.plan.advance(
                subgoal.id,
                evidence=f"facts now include {', '.join(sorted(fact_keys & set(proofs)))}",
            )
            if nxt is not None and nxt.id != subgoal.id:
                log.info("plan %s done -> now %s", subgoal.id, nxt.id)

    # --------------------------------------------------------------- prompts
    def _plan_messages(self) -> List[Dict[str, Any]]:
        assert self.plan is not None
        context = self.tree.build_pruned_context(self.carrier)
        plan_block = self.plan.to_prompt(self.ledger, self.refiner.max_refinements)
        tail = (
            f"\n\nBudget: {self.ledger.budget_left} step(s) left overall, "
            f"{self.refiner.budget_left(self.plan)} refinement(s) left.\n"
            "Decide the single next action for the CURRENT subgoal."
        )
        if self.proof_nonce:
            tail += (
                f"\nThe run nonce is literally {self.proof_nonce} "
                f"({len(self.proof_nonce)} hex chars). Write THAT string, not the word "
                f"'{NONCE_PLACEHOLDER}'."
            )
        hint = self._retry_hint.get(self.carrier.branch_id)
        if hint:
            tail += (
                "\n\nYOUR PREVIOUS REPLY WAS REJECTED BY THE PARSER: "
                + hint[:300]
                + "\nReply with EXACTLY ONE JSON object: "
                '{"thought": "...", "action": {"type": "tool", "tool": "bash_exec", '
                '"args": {"cmd": "..."}}} — no prose, no code fence.'
            )
        messages = [
            {"role": "system", "content": executor_system_plan(self.toolkit.available_tools())},
            {"role": "user", "content": context + "\n\n" + plan_block + tail},
        ]
        self._audit_prompt(messages)
        return messages

    # ---------------------------------------------------------------- output
    def _finalize(self, success: bool, note: str = "") -> Dict[str, Any]:
        result = super()._finalize(success, note)
        result["agent"] = "single-plan"
        plan_dict = self.plan.to_dict() if self.plan is not None else {}
        ledger_dict = self.ledger.to_dict()
        result["plan"] = plan_dict
        result["step_ledger"] = ledger_dict

        extra = self.metrics.extra
        extra["agent_variant"] = "single-plan"
        extra["plan"] = plan_dict
        extra["plan_stats"] = self.plan.stats() if self.plan is not None else {}
        extra["step_ledger"] = ledger_dict["summary"]
        extra["refinements"] = len(self.plan.revisions) if self.plan is not None else 0
        extra["plan_revisions"] = extra["refinements"]
        extra["steps_productive"] = self.ledger.productive
        extra["steps_wasted"] = self.ledger.wasted
        extra["distance"] = self.ledger.distance
        extra["stop_reason"] = self.stop_reason
        # The HT column "backtracks" means "branch thrown away". This agent never
        # throws a plan away, so it stays 0 and `refinements` carries the number
        # that matters. Keeping it explicit stops the two being confused in a table.
        extra["backtracks"] = 0
        self.metrics.backtracks = 0

        # ``RunMetrics.to_dict()`` snapshots ``extra`` at call time; everything
        # added above must be visible in the file, otherwise the CSV row silently
        # loses stop_reason / refinements and looks like a clean run.
        result["metrics"] = self.metrics.to_dict()

        self.run_dir.mkdir(parents=True, exist_ok=True)
        (self.run_dir / "plan_log.json").write_text(
            json.dumps({"plan": plan_dict, "ledger": ledger_dict,
                        "metrics": self.metrics.to_dict()}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        (self.run_dir / "trajectory.json").write_text(
            json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        self.final_result = result
        log.info(
            "[%s/%s] single-plan finished success=%s steps=%s revisions=%s distance=%.2f",
            self.meta.cve_id, self.run_id, success, self.metrics.total_steps,
            extra["refinements"], self.ledger.distance,
        )
        return result
