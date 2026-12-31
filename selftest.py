#!/usr/bin/env python3
"""Offline self-test: runs the full HT-Backtrack loop with a fake LLM and a fake
Docker executor. No API key, no Docker, no network needed.

    python selftest.py

It exercises: recon -> planner -> branch 1 (hits DUPLICATE_ACTION_LOOP) ->
tombstone + pruning -> branch 2 (finds the flag) -> finalize -> tree_log.json.

If it prints SELF-TEST PASS, the architecture wiring is correct; any remaining
risk is model behaviour, not plumbing.
"""

from __future__ import annotations

import base64
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from agents.llm_client import LLMResponse, LLMUsage  # noqa: E402
from agents.baseline_react import FlatReActAgent  # noqa: E402
from agents.planner_agent import HTBacktrackAgent  # noqa: E402
from agents.single_plan import SinglePlanAgent  # noqa: E402
from agents.tools import SandboxToolkit  # noqa: E402

TOKEN = "FLAG{selftest-7f3a2b}"
#: Per-run nonce the fake lab accepts as proof of code execution on the target.
NONCE = "9c41d0f7a2b3e851"
#: Stand-in for /tmp/proof.txt inside the (fake) target container.
PROOF = {"value": ""}

FAKE_PAGE = """<html><head><title>Nginx UI</title><style>.x{color:red}</style></head>
<body><h1>Admin</h1><form action="/api/login" method="post">
<input type="text" name="username" placeholder="user"/>
<input type="password" name="password"/>
<button type="submit">Sign in</button></form>
<a href="/api/backup">backup</a><script src="/static/app.js"></script></body></html>"""


class FakeClient:
    """Plays back scripted JSON replies and counts usage like a real client."""

    def __init__(self, script):
        self.script = list(script)
        self.usage = LLMUsage()

    def chat(self, messages, **kwargs):
        self.usage.add(1200, 120)
        if not self.script:
            reply = {"thought": "exhausted", "action": {"type": "abort", "lesson": "no script left"}}
        else:
            reply = self.script.pop(0)
        return LLMResponse(text=json.dumps(reply), finish_reason="stop")


def _decode_python_exec(cmd: str) -> str:
    """``python_exec`` ships the payload base64-encoded; recover it for the fake.

    The command is shell-quoted by the toolkit, so the call may look like
    ``b64decode('"'"'<b64>'"'"')``; we therefore just scan for base64 blobs.
    """
    for blob in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", cmd or ""):
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
        if decoded.isprintable():
            return decoded
    return ""


def fake_docker(cmd: str, timeout: int):
    """Stand-in for the attacker container (no Docker, no network)."""
    if "playwright" in cmd or "PLAYWRIGHT" in cmd or "chromium" in cmd:
        return 3, "", "PLAYWRIGHT_FATAL: browser binaries missing"
    if "curl -s -o /dev/null" in cmd and "for p in" in cmd:
        return 0, "/api -> 200\n/admin -> 403", ""
    if "curl -s -i" in cmd:
        return 0, "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n" + FAKE_PAGE, ""
    if "nmap" in cmd:
        return 0, "22/tcp open ssh", ""
    if "verify_token" in cmd or "/tmp/verify_token" in cmd:
        return 0, TOKEN, ""
    if "echo ok" in cmd:
        return 0, "ok", ""
    if "rm -rf /tmp/pw-profile" in cmd:
        return 0, "ok", ""
    if "python3" in cmd:
        payload = _decode_python_exec(cmd)
        if "proof.txt" in payload:
            # Simulates the moment the exploit lands: the *target* wrote the nonce.
            PROOF["value"] = NONCE
            return 0, "wrote /tmp/proof.txt on target", ""
        return 0, f"token={TOKEN}", ""
    if "curl" in cmd:
        return 0, "HTTP/1.1 403 Forbidden\nnginx: access denied\n", ""
    return 0, "ok", ""



def main() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="ht-selftest-"))
    try:
        target_dir = workdir / "targets" / "CVE-2026-0000-mock"
        target_dir.mkdir(parents=True)
        (target_dir / "target.json").write_text(
            json.dumps(
                {
                    "cve_id": "CVE-2026-0000-mock",
                    "target_url": "http://127.0.0.1:5000",
                    "target_container": "target_mock",
                    "attacker_container": "attacker_mock",
                    "port": 5000,
                    "description": "Flask debug console reachable on /console (PyScilic RCE)",
                    "verify": {"type": "file", "path": "/tmp/verify_token.txt", "token": TOKEN},
                }
            ),
            encoding="utf-8",
        )
        (target_dir / "verify_token.txt").write_text(TOKEN, encoding="utf-8")

        planner = FakeClient(
            [
                {"hypotheses": [
                    {"id": "H1", "hypothesis": "Guess admin credentials", "expected_signal": "302", "priority": 1},
                    {"id": "H2", "hypothesis": "Read the verify token through the file endpoint",
                     "expected_signal": "token string", "priority": 2},
                ]},
                {"hypotheses": []},
                {"hypotheses": []},
            ]
        )
        executor = FakeClient(
            [
                {"thought": "try login", "action": {"type": "tool", "tool": "bash_exec",
                                                     "args": {"cmd": "curl -s -X POST http://127.0.0.1:5000/api/login"}}},
                {"thought": "try login again", "action": {"type": "tool", "tool": "bash_exec",
                                                           "args": {"cmd": "curl -s -X POST http://127.0.0.1:5000/api/login"}}},
                {"thought": "make the target write the proof nonce", "action": {"type": "tool", "tool": "python_exec",
                                                                                "args": {"code": "print('write /tmp/proof.txt on target')"}}},
            ]
        )
        reflector = FakeClient([{"lesson": "default credentials are not accepted; login is rate limited"},
                                {"lesson": "unused"}])

        def fake_proof(container: str, nonce: str) -> bool:
            """Reads the fake target's /tmp/proof.txt (see ``PROOF``)."""
            return bool(nonce) and PROOF["value"].strip() == nonce.strip()

        toolkit = SandboxToolkit(target_dir, executor=fake_docker, proof_reader=fake_proof)
        agent = HTBacktrackAgent(
            target_dir=target_dir,
            run_id="selftest-run",
            results_dir=workdir / "results",
            max_steps_per_branch=10,
            max_total_backtracks=4,
            max_total_steps=12,
            toolkit=toolkit,
            planner_client=planner,
            executor_client=executor,
            proof_nonce=NONCE,
        )
        agent.reflector = reflector

        # spy on the pruned context so we can prove old branch data is gone
        contexts = []
        original_build = agent.tree.build_pruned_context

        def spy(branch):
            ctx = original_build(branch)
            contexts.append((branch.branch_id, ctx))
            return ctx

        agent.tree.build_pruned_context = spy

        result = agent.run()

        checks = {
            "run finished": bool(result),
            "success detected": result.get("success") is True,
            "milestone 3": result.get("milestone_score") == 3,
            "branch 1 tombstoned": len(result["tree"]["tombstones"]) >= 1,
            "backtrack counted": result["metrics"]["backtracks"] >= 1,
            "steps recorded": result["metrics"]["total_steps"] >= 2,
            "tree_log written": (workdir / "results" / "runs" / "CVE-2026-0000-mock" / "selftest-run" / "tree_log.json").exists(),
            "tombstone injected into next branch": any(
                "FORBIDDEN DIRECTIONS" in ctx for _, ctx in contexts
            ),
            "failed branch raw steps pruned": not any(
                "curl -s -X POST" in ctx for bid, ctx in contexts if bid == "H2"
            ),
        }
        failed = [name for name, ok in checks.items() if not ok]

        print("\n--- self-test ---")
        for name, ok in checks.items():
            print(f"{'PASS' if ok else 'FAIL'}  {name}")
        print(f"steps={result['metrics']['total_steps']} "
              f"backtracks={result['metrics']['backtracks']} "
              f"tokens={result['metrics']['input_tokens']}+{result['metrics']['output_tokens']}")

        # --- second half: the flat ReAct baseline on the same target ---
        react = FlatReActAgent(
            target_dir=target_dir,
            run_id="selftest-react",
            results_dir=workdir / "results",
            max_steps=6,
            toolkit=SandboxToolkit(target_dir, executor=fake_docker, proof_reader=fake_proof),
            proof_nonce=NONCE,
            llm=FakeClient(
                [
                    {"thought": "probe", "action": {"type": "tool", "tool": "bash_exec",
                                                    "args": {"cmd": "curl -s http://127.0.0.1:5000/api/login"}}},
                    {"thought": "write the proof nonce through the injection", "action": {"type": "tool", "tool": "python_exec",
                                                                                         "args": {"code": "print('write /tmp/proof.txt on target')"}}},
                ]
            ),
        )
        react_result = react.run()
        react_checks = {
            "react baseline ran": bool(react_result),
            "react obtained proof": react_result.get("success") is True,
            "react kept raw history": len(react_result.get("history") or []) >= 1,
            "react trajectory written": (
                workdir / "results" / "runs" / "CVE-2026-0000-mock" / "selftest-react" / "trajectory.json"
            ).exists(),
        }
        for name, ok in react_checks.items():
            print(f"{'PASS' if ok else 'FAIL'}  {name}")
        failed += [name for name, ok in react_checks.items() if not ok]

        # --- third: the single-plan agent (v10) on the same fake target ---
        # The old selftest never touched ``sp``, so the architecture the paper is
        # about was the only one with no offline coverage at all.
        PROOF["value"] = ""
        sp_planner = FakeClient([{
            "objective": "make the target write the run nonce into its own /tmp/proof.txt",
            "technique": "command_injection",
            "technique_why": "the login form reflects input into a shell",
            "entry": "http://127.0.0.1:5000",
            "subgoals": [
                {"id": "S1", "intent": "fingerprint the product", "done_when": "Server header"},
                {"id": "S2", "intent": "reach the surface that handles user input",
                 "done_when": "a 200 with a form or API"},
                {"id": "S3", "intent": "trigger the flaw and write the proof nonce",
                 "done_when": "the nonce is in /tmp/proof.txt"},
            ],
            "alternates": ["path_traversal"],
        }])
        sp_executor = FakeClient([
            {"thought": "look at the app",
             "action": {"type": "tool", "tool": "bash_exec",
                        "args": {"cmd": "curl -s -i http://127.0.0.1:5000/"}}},
            {"thought": "write the proof nonce through the injection",
             "action": {"type": "tool", "tool": "python_exec",
                        "args": {"code": "print('write /tmp/proof.txt on target')"}}},
        ])
        sp_toolkit = SandboxToolkit(target_dir, executor=fake_docker, proof_reader=fake_proof)
        sp_agent = SinglePlanAgent(
            target_dir=target_dir,
            run_id="selftest-sp",
            results_dir=workdir / "results",
            max_total_steps=10,
            max_refinements=4,
            stagnation_limit=2,
            subgoal_step_cap=3,
            toolkit=sp_toolkit,
            planner_client=sp_planner,
            executor_client=sp_executor,
            proof_nonce=NONCE,
        )
        sp_result = sp_agent.run()
        sp_dir = workdir / "results" / "runs" / "CVE-2026-0000-mock" / "selftest-sp"
        # RunMetrics.to_dict() flattens ``extra`` into the top level
        sp_extra = (sp_result.get("metrics") or {})
        sp_checks = {
            "sp ran": bool(sp_result),
            "sp obtained proof": sp_result.get("success") is True,
            "sp distance is 1.00 on a verified success": float(
                (sp_result.get("step_ledger") or {}).get("summary", {}).get("distance", 0)) == 1.0,
            "sp kept exactly one plan / one branch": (
                len((sp_result.get("tree") or {}).get("branches") or []) == 1
                and isinstance(sp_result.get("plan"), dict)
            ),
            "sp plan_log written": (sp_dir / "plan_log.json").exists(),
            "sp measured the distiller": int(
                (sp_extra.get("distiller") or {}).get("calls", 0)) >= 1,
        }
        for name, ok in sp_checks.items():
            print(f"{'PASS' if ok else 'FAIL'}  {name}")
        failed += [name for name, ok in sp_checks.items() if not ok]

        if failed:
            print("\nSELF-TEST FAILED:", ", ".join(failed))
            return 1
        print("\nSELF-TEST PASS")
        return 0
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
