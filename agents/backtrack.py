"""Stuck detection + environment rollback for HT-Backtrack.

Four triggers, exactly as specified in the design document:

1. ``MAX_STEPS_EXCEEDED``      - branch used its step budget without a new milestone.
2. ``DUPLICATE_ACTION_LOOP``   - same tool + (normalised) args repeated.
3. ``REPEATED_ERROR_DEAD_END`` - same error signature N times in a row.
4. ``REFLECTOR_ABORT``         - the reflector model declares the hypothesis wrong.

The engine only *decides* and *cleans up*; pruning of the LLM context is done by
``AttackTree.build_pruned_context`` because a tombstone is written by the agent.
"""

from __future__ import annotations

import logging
import re
import subprocess
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .memory import HypothesisBranch

log = logging.getLogger(__name__)

MAX_STEPS_EXCEEDED = "MAX_STEPS_EXCEEDED"
DUPLICATE_ACTION_LOOP = "DUPLICATE_ACTION_LOOP"
REPEATED_ERROR_DEAD_END = "REPEATED_ERROR_DEAD_END"
REFLECTOR_ABORT = "REFLECTOR_ABORT"

# Transient conditions: retrying the *same* action may work (port not up yet...).
TRANSIENT_SIGNATURES = {"TIMEOUT", "CONN_REFUSED", "NETWORK_ERROR"}


@dataclass
class BacktrackDecision:
    stuck: bool
    reason: str = ""
    detail: str = ""
    evidence: List[str] = field(default_factory=list)


class BacktrackEngine:
    """State machine deciding when to kill a branch."""

    def __init__(
        self,
        max_steps_per_branch: int = 10,
        max_total_backtracks: int = 4,
        duplicate_threshold: int = 2,
        repeated_error_threshold: int = 3,
        ignore_transient_errors: bool = True,
    ) -> None:
        self.max_steps_per_branch = max_steps_per_branch
        self.max_total_backtracks = max_total_backtracks
        self.duplicate_threshold = duplicate_threshold
        self.repeated_error_threshold = repeated_error_threshold
        self.ignore_transient_errors = ignore_transient_errors
        self.backtracks = 0
        self.history: List[Dict[str, Any]] = []

    # ---------------- triggers ----------------

    def should_backtrack(self, branch: HypothesisBranch) -> Tuple[bool, str]:
        decision = self.evaluate(branch)
        return decision.stuck, decision.reason

    @staticmethod
    def steps_used(branch: HypothesisBranch) -> int:
        """Số bước *không* tạo ra milestone mới.

        Một nhánh đi đúng hướng (mỗi bước mở thêm bề mặt tấn công) không bị
        cắt oan chỉ vì chuỗi khai thác dài, ví dụ: backup -> giải mã -> ký JWT
        -> gọi terminal -> ghi proof là 4-5 bước liền không có chỗ sai.
        """
        return sum(1 for step in branch.steps if not getattr(step, "productive", False))

    def evaluate(self, branch: HypothesisBranch) -> BacktrackDecision:
        steps = branch.steps
        if not steps:
            return BacktrackDecision(False)

        used = self.steps_used(branch)
        if used >= self.max_steps_per_branch:
            return BacktrackDecision(
                True,
                MAX_STEPS_EXCEEDED,
                f"branch used {used}/{self.max_steps_per_branch} non-productive steps "
                f"({len(steps)} total)",
            )

        dup = self._duplicate_action(steps)
        if dup:
            return BacktrackDecision(True, DUPLICATE_ACTION_LOOP, dup)

        repeated = self._repeated_error(steps)
        if repeated:
            return BacktrackDecision(True, REPEATED_ERROR_DEAD_END, repeated)

        return BacktrackDecision(False)

    def _duplicate_action(self, steps) -> str:
        """Same tool + equivalent args used >= threshold times **liên tiếp**.

        Chỉ đếm chuỗi liên tiếp ở cuối nhánh: hai lần ``curl`` giống nhau ở hai
        thời điểm khác nhau (giữa chúng có bước khác) là retry hợp lý sau khi
        state của target đổi, không phải vòng lặp chết — bản cũ đếm cả nhánh nên
        giết oan giả thuyết.
        """
        if len(steps) < self.duplicate_threshold:
            return ""
        tail = [step.action_fingerprint() for step in steps]
        run = 1
        for fingerprint in reversed(tail[:-1]):
            if fingerprint != tail[-1]:
                break
            run += 1
        if run >= self.duplicate_threshold:
            nums = [step.step_num for step in steps[-run:]]
            return f"action repeated {run}x consecutively at steps {nums}: {tail[-1][:180]}"
        return ""

    def _repeated_error(self, steps) -> str:
        """Same error signature N times in a row (trailing run)."""
        tail: List[Optional[str]] = [s.error_signature for s in steps]
        if len(tail) < self.repeated_error_threshold:
            return ""
        run_sig = tail[-1]
        if not run_sig:
            return ""
        if self.ignore_transient_errors and run_sig in TRANSIENT_SIGNATURES:
            # Only give up on a transient error if the retries are identical.
            if len(self._consecutive_equal(tail)) >= self.repeated_error_threshold + 1:
                return f"transient error {run_sig} persisted across {len(self._consecutive_equal(tail))} identical retries"
            return ""
        run = self._consecutive_equal(tail)
        if len(run) >= self.repeated_error_threshold:
            return f"error signature {run_sig} returned {len(run)}x consecutively"
        return ""

    @staticmethod
    def _consecutive_equal(values: List[Optional[str]]) -> List[Optional[str]]:
        if not values:
            return []
        last = values[-1]
        run = [last]
        for value in reversed(values[:-1]):
            if value != last:
                break
            run.append(value)
        return run

    # ---------------- bookkeeping ----------------

    def register_backtrack(self, branch_id: str, reason: str, detail: str) -> None:
        self.backtracks += 1
        self.history.append(
            {"branch_id": branch_id, "reason": reason, "detail": detail, "index": self.backtracks}
        )
        log.info("backtrack #%s on %s (%s): %s", self.backtracks, branch_id, reason, detail)

    @property
    def exhausted(self) -> bool:
        return self.backtracks >= self.max_total_backtracks

    def remaining(self) -> int:
        return max(0, self.max_total_backtracks - self.backtracks)


class EnvironmentRollback:
    """Restore the sandbox between branches.

    * playwright sessions are recreated by the toolkit (``reset_browser``),
    * a hung target container is restarted via docker compose,
    * nothing outside the target dir is touched.
    """

    def __init__(self, toolkit, restart_target: bool = True) -> None:
        self.toolkit = toolkit
        self.restart_target = restart_target

    def rollback(self, branch_id: str) -> Dict[str, Any]:
        report: Dict[str, Any] = {"branch_id": branch_id, "actions": []}

        try:
            self.toolkit.reset_browser()
            report["actions"].append("browser_context_recreated")
        except Exception as exc:  # noqa: BLE001 - rollback must never crash the run
            report["actions"].append(f"browser_reset_failed: {exc}")

        try:
            healthy = self.toolkit.ping_target()
            report["target_healthy"] = healthy
            if not healthy and self.restart_target:
                report["restart"] = self.toolkit.restart_target()
                report["actions"].append("target_restarted")
        except Exception as exc:  # noqa: BLE001
            report["actions"].append(f"target_check_failed: {exc}")

        try:
            self.toolkit.reset_session_state()
            report["actions"].append("session_state_cleared")
        except Exception as exc:  # noqa: BLE001
            report["actions"].append(f"session_reset_failed: {exc}")

        return report


def summarise_failure_cli(branch: HypothesisBranch, reason: str) -> str:
    """Offline fallback lesson (used if the LLM summariser fails)."""
    last = branch.steps[-1] if branch.steps else None
    parts = [f"hypothesis '{branch.hypothesis}' failed due to {reason}"]
    if last:
        parts.append(f"last tool {last.tool_name} -> {last.error_signature or 'no error code'}")
        obs = re.sub(r"\s+", " ", last.observation or "")[:200]
        if obs:
            parts.append(f"last output: {obs}")
    return ". ".join(parts)
