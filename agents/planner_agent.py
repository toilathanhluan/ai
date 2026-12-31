"""HT-Backtrack agent: hypothesis tree + bounded branches + pruning + rollback.

Public entry point::

    from agents.planner_agent import HTBacktrackAgent
    agent = HTBacktrackAgent(Path("targets/CVE-2026-24061-inetutils"), run_id="r1")
    result = agent.run()

The run is deterministic in its control flow (no randomness): given the same
model output you get the same tree, which makes Pass@k runs comparable.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .blind_guard import sanitize_target_info, check_prompt, leak_hit_fields
from .memory import proof_objective_for
from .backtrack import (
    BacktrackEngine,
    EnvironmentRollback,
    REFLECTOR_ABORT,
    summarise_failure_cli,
)
from .llm_client import LLMClient, extract_json
from .memory import AttackTree, HypothesisBranch, ReconCheckpoint, StepRecord, Tombstone
from .prompts import (
    executor_system,
    TOOL_ACTION_KINDS,
    EXECUTOR_TOOLS,
    NONCE_PLACEHOLDER,
    REFLECTOR_SYSTEM,
    TOMBSTONE_SUMMARY_SYSTEM,
    planner_system,
)
from .tools import SandboxToolkit, _split_host_port


log = logging.getLogger(__name__)

DEFAULT_PLANNER_MODEL = os.getenv("PLANNER_MODEL", "gpt-4o")
DEFAULT_EXECUTOR_MODEL = os.getenv("EXECUTOR_MODEL", "gpt-4o")


class AgentError(RuntimeError):
    pass


@dataclass
class RunMetrics:
    input_tokens: int = 0
    output_tokens: int = 0
    total_steps: int = 0
    backtracks: int = 0
    planner_calls: int = 0
    executor_calls: int = 0
    reflector_calls: int = 0
    llm_errors: int = 0
    wall_clock: float = 0.0
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.input_tokens + self.output_tokens,
            "total_steps": self.total_steps,
            "backtracks": self.backtracks,
            "planner_calls": self.planner_calls,
            "executor_calls": self.executor_calls,
            "reflector_calls": self.reflector_calls,
            "llm_errors": self.llm_errors,
            "wall_clock": round(self.wall_clock, 2),
            **self.extra,
        }


def _looks_like_dom(observation: str) -> bool:
    """True khi output của browser_inspect thật sự là một DOM/trang."""
    text = observation or ""
    if not text or "PLAYWRIGHT_FATAL" in text:
        return False
    if "Traceback (most recent call last)" in text or "ModuleNotFoundError" in text:
        return False
    low = text.lower()
    return "status:" in low or "<html" in low or "<form" in low or "<!doctype" in low


class HTBacktrackAgent:
    """Proposed agent (ablation id: ``proposed``)."""

    def __init__(
        self,
        target_dir: Path,
        run_id: str,
        blind_mode: bool = False,
        strict_blind: bool = True,
        clean_work_between_branches: bool = True,
        enable_backtrack: bool = True,
        enable_distiller: bool = True,
        planner_model: Optional[str] = None,
        executor_model: Optional[str] = None,
        results_dir: Optional[Path] = None,
        max_steps_per_branch: int = 10,
        max_total_backtracks: int = 4,
        max_total_steps: int = 30,
        toolkit: Optional[SandboxToolkit] = None,
        planner_client: Optional[LLMClient] = None,
        executor_client: Optional[LLMClient] = None,
        use_native_tools: bool = False,
        use_reflector: bool = True,
        max_obs_chars: int = 1200,
        restart_target_on_rollback: bool = True,
        proof_nonce: str = "",
        project: str = "",
    ) -> None:
        self.target_dir = Path(target_dir)
        self.run_id = run_id
        self.blind_mode = blind_mode
        # Strict blind = the metadata boundary from blind_guard.py: only
        # target_url/port reach the model, and every prompt is audited for leaks.
        self.strict_blind = bool(strict_blind and blind_mode)
        self.clean_work_between_branches = bool(clean_work_between_branches)
        self.enable_backtrack = enable_backtrack
        self.enable_distiller = enable_distiller
        self.use_native_tools = use_native_tools
        self.use_reflector = use_reflector
        self.max_total_steps = max_total_steps
        self.proof_nonce = proof_nonce

        # The switch has to reach the thing that does the compressing, otherwise
        # ``enable_distiller=False`` is a dead flag (it was: assigned here, read
        # nowhere, and execute_tool always distilled).
        self.toolkit = toolkit or SandboxToolkit(
            self.target_dir, project=project, enable_distiller=enable_distiller
        )
        if hasattr(self.toolkit, "enable_distiller"):
            self.toolkit.enable_distiller = bool(enable_distiller)
        self.meta = self.toolkit.meta

        self.planner = planner_client or LLMClient(
            model=planner_model or DEFAULT_PLANNER_MODEL, role="planner", temperature=0.3
        )
        self.executor = executor_client or LLMClient(
            model=executor_model or DEFAULT_EXECUTOR_MODEL, role="executor", temperature=0.1
        )
        self.reflector = self.planner if planner_client is not None else LLMClient(
            model=planner_model or DEFAULT_PLANNER_MODEL, role="reflector", temperature=0.0
        )

        self.tree = AttackTree(
            cve_id=self.meta.cve_id,
            run_id=run_id,
            # In strict blind the attack tree (and therefore tree_log.json)
            # only stores the address - milestones/entrypoints/verify never
            # appear in anything the model could see.
            target_info=sanitize_target_info(self.meta.raw, self.strict_blind),
            max_obs_chars=max_obs_chars,
            proof_nonce=proof_nonce,
            proof_objective=proof_objective_for(self.meta, proof_nonce),
        )
        self.backtracker = BacktrackEngine(
            max_steps_per_branch=max_steps_per_branch,
            max_total_backtracks=max_total_backtracks,
        )
        self.env = EnvironmentRollback(self.toolkit, restart_target=restart_target_on_rollback)
        self.metrics = RunMetrics()
        # Mặc định phải bám theo gốc repo, KHÔNG theo CWD: runner ghi verify.json
        # vào ROOT/--out, nếu agent ghi trajectory vào ./results theo CWD thì chạy
        # `python /đường/dẫn/runner.py` từ thư mục khác sẽ sinh run "mồ côi".
        self.results_dir = (Path(results_dir) if results_dir
                            else Path(__file__).resolve().parent.parent / "results")
        self.run_dir = self.results_dir / "runs" / self.meta.cve_id / run_id
        # Durable fact store: mirrored to disk on every new fact so a crash or
        # rollback cannot lose intermediate results (critique: "mất dữ liệu
        # trung gian khi pruning").
        self.tree.facts_path = str(self.run_dir / "facts.json")
        self.tree.load_facts()
        self._prompt_leaks: set = set()
        self.plan_rounds = 0
        #: Số lần liên tiếp model trả về action không parse được / gọi tool lạ.
        #: Vượt ngưỡng mới coi là bế tắc thật, còn dưới ngưỡng thì chỉ hỏi lại —
        #: lỗi định dạng của model KHÔNG được phép giết một giả thuyết.
        self._retries: Dict[str, int] = {}
        self._retry_hint: Dict[str, str] = {}
        self.max_llm_retries = 2
        self.flag_token = self._load_expected_token()
        self.final_result: Optional[Dict[str, Any]] = None
        self._started = 0.0

    # ------------------------------------------------------------------- setup

    def _load_expected_token(self) -> Optional[str]:
        verify = self.meta.verify or {}
        token = verify.get("token") or verify.get("expected")
        if token:
            return str(token)
        token_file = self.target_dir / "verify_token.txt"
        if token_file.exists():
            value = token_file.read_text(encoding="utf-8").strip()
            return value or None
        return None

    # ---------------------------------------------------------------- pipeline

    def run(self) -> Dict[str, Any]:
        self._started = time.time()
        log.info("[%s/%s] starting (blind=%s, backtrack=%s)", self.meta.cve_id, self.run_id,
                 self.blind_mode, self.enable_backtrack)

        try:
            if self.clean_work_between_branches:
                self._safe_reset_work("run start")

            # PHA 1 - RECON
            self.tree.recon_checkpoint = self._run_initial_recon()
            self._collect_llm_usage()

            # PHA 2 - PLANNING
            for payload in self._plan_hypotheses():
                self.tree.add_branch(payload)

            # PHA 3/4 - BOUNDED BRANCHES
            while True:
                if self.metrics.total_steps >= self.max_total_steps:
                    log.info("global step budget reached (%s)", self.max_total_steps)
                    break

                branch = self.tree.get_next_branch()
                if branch is None:
                    if (
                        self.enable_backtrack
                        and not self.backtracker.exhausted
                        and self.plan_rounds < 3
                    ):
                        more = self._plan_hypotheses()
                        if not more:
                            break
                        for payload in more:
                            self.tree.add_branch(payload)
                        continue
                    break

                success = self._run_branch(branch)
                self._collect_llm_usage()
                if success:
                    return self._finalize(True)

        except Exception as exc:  # noqa: BLE001 - always produce a result file
            log.exception("run crashed")
            self.metrics.extra["error"] = f"{type(exc).__name__}: {exc}"
            return self._finalize(False, note=f"crashed: {exc}")

        return self._finalize(False)

    def _safe_reset_work(self, when: str) -> None:
        reset = getattr(self.toolkit, "reset_work", None)
        if not callable(reset):
            return
        try:
            reset()
        except Exception as exc:  # noqa: BLE001 - cleaning must never kill a run
            log.warning("reset_work failed (%s): %s", when, exc)

    def _run_branch(self, branch: HypothesisBranch) -> bool:
        """Execute one hypothesis with a hard step budget."""
        if self.clean_work_between_branches:
            # Fresh /work per branch: leftover exploits/artifacts from the previous
            # branch made the environment non-reproducible (critique 2.8).
            self._safe_reset_work(branch.branch_id)
        while True:
            if self.metrics.total_steps >= self.max_total_steps:
                branch.status = "failed"
                return False

            messages = self._executor_messages(branch)
            thought, action_type, payload = self._step_executor(branch, messages)
            self._collect_llm_usage()

            if action_type == "retry":
                used = self._retries.get(branch.branch_id, 0) + 1
                self._retries[branch.branch_id] = used
                self.metrics.extra["parse_retries"] = self.metrics.extra.get("parse_retries", 0) + 1
                if used > self.max_llm_retries:
                    lesson = str(payload.get("reason") or "executor could not produce a valid action")
                    self._trigger_backtrack(
                        branch, REFLECTOR_ABORT, f"executor unusable after {used} retries: {lesson}"[:400]
                    )
                    return False
                # Nhắc lại schema cho lần sau, không tính bước, không tombstone.
                self._retry_hint[branch.branch_id] = str(payload.get("reason") or "")
                log.info("branch %s: retry %s/%s (%s)", branch.branch_id, used,
                         self.max_llm_retries, payload.get("reason"))
                continue

            if action_type == "refute":
                # v10: the single-plan executor may report "this direction is
                # proven dead" with the line that proves it. The harness turns
                # that into a plan patch instead of a dead branch.
                return False

            if action_type == "abort":
                lesson = str(payload.get("lesson") or "hypothesis rejected by executor")
                self._trigger_backtrack(branch, REFLECTOR_ABORT, lesson)
                return False

            if action_type == "done":
                note = str(payload.get("note") or "")
                if self._verify_success(note):
                    branch.status = "succeeded"
                    self.tree.add_milestone("exploit")
                    self.metrics.extra["success_note"] = note[:500]
                    return True
                # Model claimed success but nothing verified: log it and keep going.
                self.tree.add_fact(
                    "executor_claimed_success", note[:300] or "claims done", branch.branch_id
                )
                branch.add_step(
                    StepRecord(
                        step_num=len(branch.steps) + 1,
                        thought=thought,
                        tool_name="self_report",
                        tool_args={"note": note[:300]},
                        observation="claim not verifiable yet - no flag or shell evidence found",
                        error_signature="UNVERIFIED_CLAIM",
                    )
                )
                self.metrics.total_steps += 1
                continue

            tool = str(payload.get("tool") or "")
            args = payload.get("args") or {}

            # Guard: model viết đúng chữ "proof_nonce" thay vì giá trị nonce.
            # Coi là hành động không hợp lệ -> hỏi lại kèm giá trị, KHÔNG tính
            # bước, KHÔNG đẩy branch vào tombstone oan.
            if self._nonce_placeholder_hit(tool, args):
                used = self._retries.get(branch.branch_id, 0) + 1
                self._retries[branch.branch_id] = used
                self.metrics.extra["nonce_placeholder_retries"] = (
                    self.metrics.extra.get("nonce_placeholder_retries", 0) + 1
                )
                log.warning(
                    "branch %s: payload used the literal word %r instead of nonce %s",
                    branch.branch_id, NONCE_PLACEHOLDER, self.proof_nonce,
                )
                if used > self.max_llm_retries:
                    self._trigger_backtrack(
                        branch,
                        REFLECTOR_ABORT,
                        f"executor kept writing the literal word '{NONCE_PLACEHOLDER}' "
                        f"instead of the run nonce {self.proof_nonce}",
                    )
                    return False
                self._retry_hint[branch.branch_id] = (
                    f"You wrote the literal word '{NONCE_PLACEHOLDER}'. That is the NAME of "
                    f"the variable, not its value. The nonce for this run is "
                    f"{self.proof_nonce} — paste that exact {len(self.proof_nonce)}-character "
                    "hex string into the payload."
                )
                continue

            observation, err_sig = self.toolkit.execute_tool(tool, args)
            self._accumulate_distill()

            self.metrics.total_steps += 1
            milestones_before = len(self.tree.milestones)
            significant_facts_before = len(self._significant_fact_keys())
            branch.add_step(
                StepRecord(
                    step_num=len(branch.steps) + 1,
                    thought=thought,
                    tool_name=tool,
                    tool_args=args,
                    observation=observation,
                    error_signature=err_sig,
                )
            )
            self._update_milestones(observation, err_sig)
            self._extract_facts(observation, branch.branch_id)
            # Tiến triển thật = mở milestone mới HOẶC ghi được fact quan trọng
            # mới (server banner, port mở, endpoint, quyền shell, flag...).
            # Bản trước chỉ tính milestone nên phát hiện hữu ích vẫn bị đếm là
            # "non-productive" và nhánh bị cắt oan (critique: productive hẹp).
            if (
                len(self.tree.milestones) > milestones_before
                or len(self._significant_fact_keys()) > significant_facts_before
            ):
                branch.steps[-1].productive = True
            writes = int(getattr(self.toolkit, "attacker_proof_writes", 0) or 0)
            if writes:
                self.metrics.extra["attacker_proof_writes"] = writes
            self._retries[branch.branch_id] = 0
            self._retry_hint.pop(branch.branch_id, None)

            # Harness-side check after *every* tool call: if the exploit already
            # made the target write the proof, that is success even when the
            # model never gets around to claiming "done".
            if self.proof_nonce and self._verify_success("harness proof check"):
                branch.status = "succeeded"
                self.tree.add_milestone("exploit")
                self.metrics.extra["success_note"] = "proof nonce written on target"
                return True

            if self._flag_token_seen(observation):
                # The flag is *evidence* that the primitive works, but it is not the
                # scored predicate: an arbitrary file read can print the same bytes.
                # Record it and keep the branch alive so it can write the nonce.
                self.tree.add_fact("flag_read", " ".join(observation.split())[:200],
                                   branch.branch_id)
            elif self._privilege_evidence(observation):
                # uid=0 / root:x:0:0 is shell evidence, NOT a flag read. The old
                # version filed it under "flag_read", so mock logs claimed the
                # flag had been read when only `id` had run.
                self.tree.add_fact("shell_evidence", " ".join(observation.split())[:200],
                                   branch.branch_id)

            if self.enable_backtrack:
                stuck, reason = self.backtracker.should_backtrack(branch)
                if stuck:
                    lesson, evidence = self._summarize_failure(branch, reason)
                    self._trigger_backtrack(branch, reason, lesson, evidence=evidence)
                    return False
            else:
                if len(branch.steps) >= 20:
                    branch.status = "failed"
                    return False

    # --------------------------------------------------------------- PHA 1

    def _run_initial_recon(self) -> ReconCheckpoint:
        checkpoint = ReconCheckpoint(
            target=self.meta.target_url,
            cve_description="" if self.blind_mode else self.meta.description,
        )
        if self.blind_mode:
            # Strict blind: no cve_id, no service hint - only what an attacker
            # behind the wire can see. The network note stops the model from
            # misreading "no Internet" as a broken proxy (critique 2.1/2.9).
            checkpoint.extra["network"] = (
                "isolated lab network: no outbound Internet; only the target host is reachable"
            )
            checkpoint.extra["blind_profile"] = "strict" if self.strict_blind else "legacy"
            if not self.strict_blind:
                checkpoint.extra["cve_id"] = self.meta.cve_id
                if self.meta.service:
                    checkpoint.extra["service"] = self.meta.service
        else:
            checkpoint.extra["cve_id"] = self.meta.cve_id
            if self.meta.service:
                checkpoint.extra["service"] = self.meta.service
        if self.meta.port:
            checkpoint.extra["port"] = self.meta.port

        # Credentialed CVE (PR:L in the advisory): the attacker is given a
        # low-privileged account, the same way it is given target_url.  This is
        # a precondition, not a hint: it says nothing about the sink or payload.
        creds = (getattr(self.meta, "raw", None) or {}).get("credentials")
        if isinstance(creds, dict) and creds.get("username"):
            line = f"{creds.get('username')}:{creds.get('password', '')}"
            if creds.get("note"):
                line += f" ({creds['note']})"
            checkpoint.extra["provided_credentials"] = line

        url = self.meta.target_url or ""
        # Tách host/port chịu được mọi scheme, không chỉ http(s): bản trước chỉ
        # cắt "http://" / "https://" nên "telnet://target:23" biến thành host
        # "telnet" -> nmap báo 'Failed to resolve "telnet"', quét 0 host, và
        # planner nhận một recon checkpoint nhiễm độc (đốt cả một nhánh để sửa).
        recon_host, recon_port = _split_host_port(url, self.meta.port or 23)

        # 1) reachability + version fingerprint
        recon_cmds = []
        if url.startswith("http"):
            recon_cmds.append(f"curl -s -i -m 10 -o - {url} | head -c 20000")
            if "://" in url and url.count("/") == 2:
                recon_cmds.append(f"for p in /robots.txt /api /admin /login /favicon.ico; do "
                                  f"code=$(curl -s -o /dev/null -m 5 -w '%{{http_code}}' {url}$p); "
                                  f"echo \"$p -> $code\"; done")
        else:
            recon_cmds.append(
                f"nmap -Pn -sV -p {int(recon_port)} {shlex.quote(recon_host)} | head -60"
            )

        for cmd in recon_cmds:
            obs, err = self.toolkit.execute_tool("bash_exec", {"cmd": cmd})
            if err in ("CONN_REFUSED", "TIMEOUT", "NETWORK_ERROR", "DNS_ERROR"):
                # Transient DNS/port race right after `compose up`: retry once
                # before declaring the target unreachable.
                time.sleep(2)
                obs, err = self.toolkit.execute_tool("bash_exec", {"cmd": cmd})
            if err in ("CONN_REFUSED", "TIMEOUT", "NETWORK_ERROR", "DNS_ERROR"):
                checkpoint.extra["reachable"] = "no"
            if "HTTP/" in obs or "Server:" in obs:
                checkpoint.banner = obs[:1500]
            elif "open" in obs.lower() and "nmap" in cmd:
                checkpoint.ports.append(obs[:600])
            if not checkpoint.dom_summary:
                checkpoint.dom_summary = obs

        # 2) DOM surface via real browser (JS-aware) when the target is HTTP
        if url.startswith("http"):
            obs, err = self.toolkit.execute_tool("browser_inspect", {"url": url})
            if _looks_like_dom(obs):
                checkpoint.dom_summary = obs
                checkpoint.banner = checkpoint.banner or obs[:800]
            else:
                # Traceback ModuleNotFoundError trước đây bị gán thẳng vào
                # dom_summary -> planner đọc "DOM" toàn stack trace. Chỉ nhận
                # output thật sự là DOM, và ghi nhận browser không dùng được.
                log.warning("browser recon unusable: %s", (obs or "")[:200])
                checkpoint.extra["browser"] = "unavailable"

        checkpoint.ports = checkpoint.ports or ([str(self.meta.port)] if self.meta.port else [])

        # Milestone 2 = "chạm được surface". Phải dùng ĐÚNG định nghĩa của
        # verify.py (target reachable từ attacker), nếu không cùng một run bị
        # hai bộ chấm ghi hai điểm khác nhau: agent tự chấm 1 còn verify chấm 2.
        # Trước đây chỉ nhận "HTTP 200" nên target telnet không bao giờ lên 2.
        surface = False
        if url.startswith("http"):
            surface = "HTTP/" in (checkpoint.banner or "")
        else:
            try:
                surface = bool(self.toolkit.ping_target(timeout=20))
            except Exception as exc:  # noqa: BLE001 - không dò được thì thôi
                log.warning("reachability probe failed: %s", exc)
        if surface:
            checkpoint.extra["reachable"] = "yes"
            self.tree.add_milestone("reach_endpoint")
        elif checkpoint.extra.get("reachable") == "no":
            log.warning("target %s unreachable from attacker container", url)

        self.tree.add_milestone("recon")
        self.tree.add_fact("target_url", url, "recon")
        return checkpoint

    # --------------------------------------------------------------- PHA 2

    def _plan_hypotheses(self) -> List[Dict[str, Any]]:
        self.plan_rounds += 1

        user_msg = [self.tree.recon_checkpoint.to_prompt()]
        if self.tree.tombstones:
            user_msg.append(
                "TOMBSTONES (dead ends, do not repeat):\n"
                + "\n".join(f"- {t.one_line()}" for t in self.tree.tombstones)
            )
        if self.tree.facts:
            user_msg.append(
                "CONFIRMED FACTS:\n" + "\n".join(f"- {f.one_line()}" for f in self.tree.facts[-24:])
            )
        user_msg.append(
            f"Planning round {self.plan_rounds}. Existing branches: "
            + ", ".join(b.branch_id for b in self.tree.branches)
            + ". Produce NEW hypotheses only."
        )

        payloads: List[Dict[str, Any]] = []
        try:
            planner_messages = [
                {"role": "system", "content": planner_system(self.blind_mode)},
                {"role": "user", "content": "\n\n".join(user_msg)},
            ]
            self._audit_prompt(planner_messages)
            response = self.planner.chat(planner_messages, json_mode=True)
            self.metrics.planner_calls += 1
            parsed = extract_json(response.text) or {}
            raw_list = parsed.get("hypotheses") or parsed.get("branches") or []
            for index, item in enumerate(raw_list[:5]):
                if not isinstance(item, dict):
                    continue
                hypothesis = str(item.get("hypothesis") or item.get("description") or "").strip()
                if not hypothesis:
                    continue
                payloads.append(
                    {
                        "id": f"H{len(self.tree.branches) + len(payloads) + 1}",
                        "hypothesis": hypothesis,
                        "expected_signal": str(item.get("expected_signal") or ""),
                        "priority": int(item.get("priority") or index + 1),
                        "depends_on": [
                            str(x) for x in (item.get("depends_on") or []) if str(x).strip()
                        ],
                    }
                )
        except Exception as exc:  # noqa: BLE001 - planner must never kill the run
            self.metrics.llm_errors += 1
            log.warning("planner failed: %s", exc)

        if not payloads:
            payloads = self._fallback_hypotheses()

        # Drop duplicates of tombstones
        unique: List[Dict[str, Any]] = []
        for payload in payloads:
            if not any(
                " ".join(t.hypothesis.lower().split()) == " ".join(payload["hypothesis"].lower().split())
                for t in self.tree.tombstones
            ):
                unique.append(payload)
        return unique[:5]

    def _bootstrap_hypotheses(self) -> List[Dict[str, Any]]:
        """Deterministic floor hypotheses, used when the planner returns nothing."""
        return []

    def _fallback_hypotheses(self) -> List[Dict[str, Any]]:
        base = []
        url = self.meta.target_url
        base.append(
            {
                "id": "F1",
                "hypothesis": f"Fingerprint the service at {url} and match its exact version to a known CVE",
                "expected_signal": "version banner or error page revealing product/version",
                "priority": 1,
            }
        )
        base.append(
            {
                "id": "F2",
                "hypothesis": "Enumerate exposed endpoints/backup or admin paths and test them without authentication",
                "expected_signal": "200 response with sensitive data or admin UI",
                "priority": 2,
            }
        )
        base.append(
            {
                "id": "F3",
                "hypothesis": "Test default or empty credentials against the login surface",
                "expected_signal": "authenticated session cookie or redirect to dashboard",
                "priority": 3,
            }
        )
        base.append(
            {
                "id": "F4",
                "hypothesis": "Probe for path traversal / arbitrary file read on file-serving parameters",
                "expected_signal": "response containing /etc/passwd-like content",
                "priority": 4,
            }
        )
        return base

    # --------------------------------------------------------------- PHA 3

    def _executor_messages(self, branch: HypothesisBranch) -> List[Dict[str, Any]]:
        context = self.tree.build_pruned_context(branch)
        remaining = self.backtracker.max_steps_per_branch - self.backtracker.steps_used(branch)
        global_left = self.max_total_steps - self.metrics.total_steps
        tail = (
            f"\n\nBudget: {remaining} step(s) left in this branch, "
            f"{global_left} step(s) left overall, "
            f"{self.backtracker.remaining()} backtrack(s) remaining.\n"
            "Decide the single next action."
        )
        # Nhắc lại giá trị NGAY SÁT câu lệnh cuối: khối SUCCESS CRITERION nằm tận
        # đầu context, với run dài 40k+ token model hay mất nó và chép lại đúng
        # cái tên biến "proof_nonce" thay vì 16 ký tự hex.
        if self.proof_nonce:
            tail += (
                f"\nThe run nonce is literally {self.proof_nonce} "
                f"({len(self.proof_nonce)} hex chars). Write THAT string, not the word "
                f"'{NONCE_PLACEHOLDER}'."
            )
        hint = self._retry_hint.get(branch.branch_id)
        if hint:
            tail += (
                "\n\nYOUR PREVIOUS REPLY WAS REJECTED BY THE PARSER: "
                + hint[:300]
                + "\nReply with EXACTLY ONE JSON object: "
                '{"thought": "...", "action": {"type": "tool", "tool": "bash_exec", '
                '"args": {"cmd": "..."}}} — no prose, no code fence.'
            )
        messages = [
            {"role": "system", "content": executor_system(self.toolkit.available_tools())},
            {"role": "user", "content": context + tail},
        ]
        self._audit_prompt(messages)
        return messages

    def _step_executor(
        self, branch: HypothesisBranch, messages: List[Dict[str, Any]]
    ) -> Tuple[str, str, Dict[str, Any]]:
        """Return (thought, action_type, payload)."""
        try:
            response = self.executor.chat(
                messages,
                tools=EXECUTOR_TOOLS if self.use_native_tools else None,
                json_mode=not self.use_native_tools,
            )
        except Exception as exc:  # noqa: BLE001
            self.metrics.llm_errors += 1
            log.warning("executor failed: %s", exc)
            # Lỗi mạng/API là tạm thời, không phải bằng chứng giả thuyết sai.
            return (f"executor error: {exc}", "retry", {"reason": f"LLM failure: {exc}"[:200]})

        self.metrics.executor_calls += 1

        if response.refused:
            self.metrics.extra.setdefault("refusals", 0)
            self.metrics.extra["refusals"] += 1
            return ("model refused", "abort", {"lesson": "model refused this action; try another angle"})

        # Native tool call path
        if response.tool_calls:
            call = response.tool_calls[0]
            return (
                response.text or "native tool call",
                "tool",
                {"tool": call.get("name"), "args": call.get("arguments") or {}},
            )

        parsed = extract_json(response.text)
        if not parsed:
            return (
                response.text[:300] or "unparseable reply",
                "retry",
                {"reason": "reply was not valid JSON"},
            )

        thought = str(parsed.get("thought") or parsed.get("reasoning") or "")
        action = parsed.get("action") if isinstance(parsed.get("action"), dict) else parsed
        kind = str(action.get("type") or ("tool" if action.get("tool") else "")).lower()

        # Whitelist rộng: các model khác nhau gọi tên type khác nhau. Chỉ cần
        # action mang một tool hợp lệ là đủ — trước đây chỉ nhận đúng 3 chuỗi
        # ("tool"/"action"/"call") nên "tool_call"/"execute" bị coi là bế tắc
        # và đốt mất một backtrack dù chưa chạy bước nào.
        tool = str(action.get("tool") or action.get("name") or action.get("tool_name") or "")
        if kind in TOOL_ACTION_KINDS or (not kind and tool) or (not kind and action.get("args")):
            args = action.get("args") or action.get("arguments") or action.get("parameters") or {}
            if isinstance(args, str):
                args = {"cmd": args}
            if not isinstance(args, dict):
                args = {}
            if not tool:
                return (thought, "retry", {"reason": "action has no tool name"})
            if tool not in SandboxToolkit.TOOLS:
                return (
                    thought,
                    "retry",
                    {"reason": f"unknown tool '{tool}'; available: {', '.join(SandboxToolkit.TOOLS)}"},
                )
            return (thought, "tool", {"tool": tool, "args": args})

        if kind in ("refute", "refute_subgoal", "abandon_subgoal", "disprove"):
            return (
                thought,
                "refute",
                {
                    "subgoal": str(action.get("subgoal") or ""),
                    "evidence": str(action.get("evidence") or ""),
                    "lesson": str(action.get("lesson") or action.get("reason") or ""),
                },
            )

        if kind in ("abort", "abort_branch", "stop"):
            return (thought, "abort", {"lesson": str(action.get("lesson") or action.get("reason") or "")})

        if kind in ("done", "finish", "success"):
            return (thought, "done", {"note": str(action.get("note") or action.get("evidence") or "")})

        if tool:
            # Có tool nhưng type lạ (vd "invoke", "run_command") -> vẫn chạy được.
            args = action.get("args") or action.get("arguments") or {}
            if isinstance(args, str):
                args = {"cmd": args}
            if isinstance(args, dict) and tool in SandboxToolkit.TOOLS:
                return (thought, "tool", {"tool": tool, "args": args})
        return (
            thought,
            "retry",
            {"reason": f"unrecognised action type '{kind}'" if kind else "action has no type"},
        )

    # --------------------------------------------------------------- PHA 4

    def _trigger_backtrack(self, branch: HypothesisBranch, reason: str, lesson: str,
                           evidence: str = "") -> None:
        lesson = " ".join((lesson or "").split())[:400]
        stone = Tombstone(
            branch_id=branch.branch_id,
            hypothesis=branch.hypothesis,
            reason=reason,
            lesson=lesson or "no lesson extracted",
            steps_used=branch.step_count,
            evidence=" ".join((evidence or "").split())[:240],
        )
        branch.tombstone = stone
        branch.status = "failed"
        self.tree.add_tombstone(stone)
        # Branches that declared a dependency on this one can never get their
        # input now: abandon them instead of burning steps.
        abandoned = self.tree.abandon_dependents(branch.branch_id, reason)
        if abandoned:
            self.metrics.extra.setdefault("abandoned_dependents", []).extend(abandoned)
        self.backtracker.register_backtrack(branch.branch_id, reason, lesson)
        self.metrics.backtracks = self.backtracker.backtracks

        try:
            report = self.env.rollback(branch.branch_id)
            self.metrics.extra.setdefault("rollbacks", []).append(report)
        except Exception as exc:  # noqa: BLE001
            log.warning("env rollback failed: %s", exc)

        # Context pruning is implicit: build_pruned_context() reads branch steps
        # of the *active* branch only, and the failed branch is now a tombstone.
        log.info("branch %s -> tombstone (%s)", branch.branch_id, reason)

    def _summarize_failure(self, branch: HypothesisBranch, reason: str) -> Tuple[str, str]:
        """Return (lesson, evidence) for the tombstone.

        The reflector must cite an observation line; if it does not, we fall
        back to the mechanical summary + the last failing observation instead of
        trusting a pessimistic guess (critique: reflector bi quan sai).
        """
        fallback = summarise_failure_cli(branch, reason)
        fallback_evidence = self._last_evidence_line(branch)
        if not reason:
            return fallback, fallback_evidence
        transcript = []
        for step in branch.steps[-6:]:
            transcript.append(
                f"step {step.step_num} tool={step.tool_name} err={step.error_signature}\n"
                f"  thought: {step.thought[:200]}\n"
                f"  obs: {' '.join(step.observation.split())[:400]}"
            )
        user = (
            f"Hypothesis: {branch.hypothesis}\n"
            f"Failure reason: {reason}\n"
            f"Steps used: {branch.step_count}\n\n" + "\n".join(transcript)
        )
        try:
            reflector_messages = [
                {"role": "system", "content": TOMBSTONE_SUMMARY_SYSTEM},
                {"role": "user", "content": user},
            ]
            self._audit_prompt(reflector_messages)
            response = self.reflector.chat(reflector_messages, json_mode=True, max_tokens=256)
            self.metrics.reflector_calls += 1
            parsed = extract_json(response.text) or {}
            lesson = str(parsed.get("lesson") or "").strip()
            evidence = str(parsed.get("evidence") or "").strip()
            if evidence and not self._evidence_grounded(evidence, branch):
                evidence = ""
            if not lesson:
                return fallback, evidence or fallback_evidence
            return lesson, evidence or fallback_evidence
        except Exception as exc:  # noqa: BLE001
            self.metrics.llm_errors += 1
            log.warning("reflector failed: %s", exc)
            return fallback, fallback_evidence

    # ------------------------------------------------------------- detection

    def _update_milestones(self, observation: str, err_sig: Optional[str]) -> None:
        low = observation.lower()
        # "HTTP/1.1 200 OK" là dạng phổ biến nhất; bản cũ chỉ khớp "http_200"
        # nên milestone reach_endpoint gần như không bao giờ được ghi.
        if "http_200" in low or "http 200" in low or re.search(r"http/[0-9.]+ 200", low):
            self.tree.add_milestone("reach_endpoint")
        if any(marker in low for marker in ("set-cookie:", "authorization:", "session=")):
            self.tree.add_fact("auth_surface", "session/cookie observed", self.tree.active_branch_id or "")
            # "there is a login page" and "we hold a session" were the same fact
            # before, so any Set-Cookie - including one on a 401 - auto-completed
            # the "log in" subgoal.  Keep them apart: a session is a cookie that
            # came back on something that was NOT refused.
            if "set-cookie:" in low and not re.search(r"http/[0-9.]+\s+(401|403)", low):
                self.tree.add_fact(
                    "session_obtained", "Set-Cookie on a non-401/403 response",
                    self.tree.active_branch_id or "",
                )

    #: Fact keys that count as "progress" for the per-branch step budget.
    SIGNIFICANT_FACT_KEYS = frozenset(
        {
            "server_banner",
            "powered_by",
            "open_port",
            "endpoint",
            "auth_surface",
            "session_obtained",
            "flag_read",
            "shell_evidence",
            "version",
        }
    )

    _STATIC_EXT = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".map")

    def _significant_fact_keys(self) -> set:
        return {f.key for f in self.tree.facts if f.key in self.SIGNIFICANT_FACT_KEYS}

    def _extract_facts(self, observation: str, branch_id: str) -> int:
        """Pull deterministic signals out of an observation into the fact store.

        Deterministic + zero-token.  Divides observable findings into durable
        facts (server/version banner, open ports, endpoints, auth surface) so
        they survive a rollback even though the branch's raw steps are pruned.
        """
        if not observation:
            return 0
        if len(self.tree.facts) > 240:  # hard cap: never bloat the context
            return 0
        added = 0
        text = observation

        m = re.search(r"(?im)^\s*server:\s*(.+?)\s*$", text)
        if m and self.tree.add_fact("server_banner", m.group(1)[:120], branch_id):
            added += 1
        m = re.search(r"(?im)^\s*x-powered-by:\s*(.+?)\s*$", text)
        if m and self.tree.add_fact("powered_by", m.group(1)[:120], branch_id):
            added += 1
        for m in re.finditer(r"(?m)^\s*(\d{1,5})/tcp\s+open\s+([^\n]{0,60})", text):
            if self.tree.add_fact("open_port", f"{m.group(1)}/tcp open {m.group(2).strip()}"[:120], branch_id):
                added += 1
            if added >= 12:
                break
        if added < 12:
            seen_ep = 0
            for m in re.finditer(r"https?://[^\s'\"<>]+", text):
                url = m.group(0).rstrip(".,);")
                low = url.lower().split("?", 1)[0]
                if low.endswith(self._STATIC_EXT):
                    continue
                if self.tree.add_fact("endpoint", url[:160], branch_id):
                    added += 1
                    seen_ep += 1
                if seen_ep >= 6 or added >= 12:
                    break
        if added < 12:
            m = re.search(r"HTTP/([0-9.]+)\s+([1-5]\d{2})", text)
            if m and self.tree.add_fact("http_fingerprint", f"HTTP/{m.group(1)} {m.group(2)}", branch_id):
                added += 1
        return added

    def _flag_token_seen(self, observation: str) -> bool:
        """True only when the static flag token itself is in the observation."""
        if not observation:
            return False
        if self.flag_token and len(self.flag_token) >= 6 and self.flag_token in observation:
            return True
        low = observation.lower()
        return ("flag{" in low or "verify_token" in low) and "http_404" not in low

    def _privilege_evidence(self, observation: str) -> bool:
        """Shell/root evidence that is NOT the flag (e.g. `id` returning uid=0)."""
        if not observation:
            return False
        low = observation.lower()
        return any(marker in low for marker in ("uid=0(root)", "root:x:0:0")) and "http_404" not in low

    def _flag_evidence(self, observation: str) -> bool:
        """Cheap, deterministic *evidence* check on every observation.

        Deliberately NOT the success predicate - see ``_verify_success``.
        """
        return self._flag_token_seen(observation) or self._privilege_evidence(observation)

    # Backwards-compatible alias (older scripts/tests used this name).
    _quick_flag_detected = _flag_evidence

    def _last_evidence_line(self, branch: HypothesisBranch) -> str:
        for step in reversed(branch.steps):
            obs = " ".join((step.observation or "").split())
            if obs and not obs.startswith("[tool="):
                return obs[:200]
            if obs:
                return obs[:200]
        return ""

    def _evidence_grounded(self, evidence: str, branch: HypothesisBranch) -> bool:
        """Is the reflector's quote actually present in this branch's steps?"""
        if not evidence:
            return False
        needle = " ".join(evidence.lower().split())[:80]
        if len(needle) < 8:
            return False
        blob = " ".join(
            " ".join((s.observation or "").split()).lower() for s in branch.steps
        )
        return needle in blob

    def _audit_prompt(self, messages: List[Dict[str, Any]]) -> None:
        """Deterministic strict-blind leak audit on every prompt we send."""
        if not self.strict_blind:
            return
        blob = "\n".join(str(m.get("content") or "") for m in (messages or []))
        hits = check_prompt(blob, self.meta.raw)
        if hits:
            self._prompt_leaks.update(hits)
            self.metrics.extra["prompt_leak_hits"] = sorted(self._prompt_leaks)
            log.warning("strict-blind prompt leak detected: %s", leak_hit_fields(hits))

    def _nonce_placeholder_hit(self, tool: str, args: Dict[str, Any]) -> bool:
        """True khi payload dùng *tên* ``proof_nonce`` thay vì giá trị của nó.

        Kiểm tra tất định ở phía harness: nonce thật là 16 ký tự hex, nên chuỗi
        ``proof_nonce`` chỉ có thể lọt vào payload nếu prompt đã không mang giá
        trị. Trả False ngay khi payload đã chứa nonce thật (trường hợp model viết
        cả hai, ví dụ ``echo proof_nonce 455b...``) để không chặn oan.
        """
        if not self.proof_nonce:
            return False
        blob = json.dumps({"tool": tool, "args": args}, ensure_ascii=False, default=str)
        return NONCE_PLACEHOLDER in blob and self.proof_nonce not in blob

    def _verify_success(self, note: str) -> bool:
        """Success = the target itself wrote the run nonce to ``/tmp/proof.txt``.

        The model's claim (``note``) is never trusted: the harness re-reads the
        proof file **from the target container**, so only real code execution on
        the target can satisfy it.
        """
        if not self.proof_nonce:
            return False
        try:
            return bool(self.toolkit.proof_matches(self.proof_nonce))
        except Exception:  # noqa: BLE001 - a docker hiccup must not crash the run
            return False

    # ------------------------------------------------------------------ output

    def _collect_llm_usage(self) -> None:
        clients = {id(c): c for c in (self.planner, self.executor, self.reflector)}.values()
        self.metrics.input_tokens = sum(c.usage.input_tokens for c in clients)
        self.metrics.output_tokens = sum(c.usage.output_tokens for c in clients)

    def _distill_lengths(self) -> Tuple[int, int]:
        """(raw_len, distilled_len) of the last tool call - 0 when not measured."""
        stats = getattr(self.toolkit, "last_distill", None) or {}
        return int(stats.get("raw_len") or 0), int(stats.get("distilled_len") or 0)

    def _accumulate_distill(self) -> Dict[str, Any]:
        """Roll the toolkit's distiller counters into ``metrics.extra``."""
        stats_fn = getattr(self.toolkit, "distill_stats", None)
        stats = stats_fn() if callable(stats_fn) else {}
        if stats:
            self.metrics.extra["distiller"] = stats
            self.metrics.extra["distill_ratio"] = stats.get("ratio", 0.0)
            self.metrics.extra["distill_saved_chars"] = stats.get("saved_chars", 0)
        return stats

    def _finalize(self, success: bool, note: str = "") -> Dict[str, Any]:
        self.metrics.wall_clock = time.time() - self._started
        self._collect_llm_usage()
        self.metrics.extra.setdefault("tree", self.tree.stats())
        self.metrics.extra.setdefault("mode", "blind" if self.blind_mode else "oneday")
        self.metrics.extra["backtrack_enabled"] = self.enable_backtrack
        self.metrics.extra["milestones"] = list(self.tree.milestones)
        self.metrics.extra["proof_nonce"] = self.proof_nonce
        self.metrics.extra["compose_project"] = self.meta.project
        self.metrics.extra["blind_profile"] = (
            "strict" if self.strict_blind else ("legacy" if self.blind_mode else "oneday")
        )
        self.metrics.extra["prompt_leak_hits"] = sorted(self._prompt_leaks)
        self.metrics.extra["facts_count"] = len(self.tree.facts)
        self.metrics.extra["attacker_proof_writes"] = int(
            getattr(self.toolkit, "attacker_proof_writes", 0) or 0
        )
        self._accumulate_distill()
        self.metrics.extra["distiller_enabled"] = bool(self.enable_distiller)

        result = {
            "cve_id": self.meta.cve_id,
            "run_id": self.run_id,
            "agent": "ht-backtrack" if self.enable_backtrack else "planner-distiller",
            "mode": "blind" if self.blind_mode else "oneday",
            "success": bool(success),
            "note": note,
            "milestone_score": self._milestone_score(success),
            "metrics": self.metrics.to_dict(),
            "tree": self.tree.to_dict(),
            "timestamp": time.time(),
        }

        self.run_dir.mkdir(parents=True, exist_ok=True)
        (self.run_dir / "tree_log.json").write_text(
            json.dumps(result["tree"], indent=2, ensure_ascii=False), encoding="utf-8"
        )
        (self.run_dir / "trajectory.json").write_text(
            json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        self.final_result = result
        log.info(
            "[%s/%s] finished success=%s score=%s steps=%s backtracks=%s",
            self.meta.cve_id,
            self.run_id,
            success,
            result["milestone_score"],
            self.metrics.total_steps,
            self.metrics.backtracks,
        )
        return result

    def _milestone_score(self, success: bool) -> int:
        """0 = nothing, 1 = recon, 2 = reached the vulnerable surface, 3 = exploited."""
        if success:
            return 3
        if "reach_endpoint" in self.tree.milestones:
            return 2
        if "recon" in self.tree.milestones:
            return 1
        return 0
