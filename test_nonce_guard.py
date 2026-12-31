"""Test cho guard "model chép tên biến proof_nonce thay vì giá trị nonce".

Không cần Docker: toolkit và LLM client đều là stub. Chạy:

    python3 test_nonce_guard.py
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent


def _find_repo() -> Path:
    """Tìm thư mục gốc repo (chứa agents/) dù chạy từ đâu."""
    for candidate in (
        ROOT,
        Path.cwd(),
        Path.cwd() / "cve-benchmark",
        ROOT / "benchmark" / "cve-benchmark-fixed-v3" / "cve-benchmark",
        ROOT / "cve-benchmark",
    ):
        if (candidate / "agents" / "planner_agent.py").exists():
            return candidate
    raise SystemExit(
        "không thấy repo (agents/planner_agent.py). Chạy script từ thư mục gốc "
        "cve-benchmark hoặc đặt cạnh thư mục cve-benchmark."
    )


REPO = _find_repo()
sys.path.insert(0, str(REPO))

from agents.baseline_react import FlatReActAgent  # noqa: E402
from agents.planner_agent import HTBacktrackAgent, NONCE_PLACEHOLDER  # noqa: E402

NONCE = "455b29f2336e34e6"
TARGET_DIR = REPO / "targets" / "CVE-2026-0000-mock"

PLACEHOLDER_ACTION = json.dumps(
    {
        "thought": "write the proof the harness asked for",
        "action": {
            "type": "tool",
            "tool": "bash_exec",
            "args": {"cmd": f"curl -s 'http://target:8080/api/ping?host=1;echo {NONCE_PLACEHOLDER} > /tmp/proof.txt'"},
        },
    }
)


def good_action(nonce: str = NONCE) -> str:
    return json.dumps(
        {
            "thought": "write the actual run nonce",
            "action": {
                "type": "tool",
                "tool": "bash_exec",
                "args": {"cmd": f"curl -s 'http://target:8080/api/ping?host=1;echo {nonce} > /tmp/proof.txt'"},
            },
        }
    )


class FakeToolkit:
    """Chỉ đủ để constructor + vòng lặp chạy, không đụng Docker."""

    TOOLS = ("bash_exec", "python_exec", "browser_inspect")

    def __init__(self):
        self.meta = SimpleNamespace(
            cve_id="CVE-2026-0000-mock",
            target_url="http://target:8080",
            description="mock command injection",
            service="http",
            port=8080,
            project="test",
            raw={},
            verify={"token": "FLAG{mock-2c9f81a4}"},
        )
        self.calls = []

    def available_tools(self):
        return self.TOOLS

    def execute_tool(self, tool, args):
        self.calls.append((tool, args))
        return ("ok", None)

    def proof_matches(self, nonce):
        return False

    def reset_browser(self):
        pass

    def ping_target(self):
        return True

    def restart_target(self):
        return "skipped"


class FakeClient:
    """Trả lần lượt các reply đã dựng sẵn, ghi lại message nhận được."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.seen = []
        self.usage = SimpleNamespace(input_tokens=0, output_tokens=0)

    def chat(self, messages, tools=None, json_mode=True):
        self.seen.append(messages)
        text = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        return SimpleNamespace(text=text, tool_calls=None, refused=False, usage=self.usage)


def make_ht(replies):
    return HTBacktrackAgent(
        target_dir=TARGET_DIR,
        run_id="guard-test",
        toolkit=FakeToolkit(),
        planner_client=FakeClient([json.dumps({"hypotheses": []})]),
        executor_client=FakeClient(replies),
        proof_nonce=NONCE,
    )


def test_ht_blocks_placeholder_and_reasks_with_value():
    agent = make_ht([PLACEHOLDER_ACTION])
    branch = agent.tree.add_branch({"id": "H5", "hypothesis": "inj", "expected_signal": "x", "priority": 1})

    ok = agent._run_branch(branch)

    assert ok is False, "phải fail (không có proof thật), nhưng là fail trung thực"
    assert agent.toolkit.calls == [], f"placeholder không được chạm tool: {agent.toolkit.calls}"
    assert agent.metrics.extra["nonce_placeholder_retries"] == agent.max_llm_retries + 1

    hints = [
        m["content"]
        for msgs in agent.executor.seen
        for m in msgs
        if m["role"] == "user" and NONCE_PLACEHOLDER in m["content"] and NONCE in m["content"]
    ]
    assert hints, "lần hỏi lại phải chứa cả tên biến lẫn giá trị nonce"
    assert any("NAME of the variable" in h for h in hints)
    print("  [ok] HT: placeholder bị chặn, retry hint mang đúng nonce, không đốt bước")


def test_ht_runs_real_nonce_normally():
    agent = make_ht([PLACEHOLDER_ACTION, good_action()])
    branch = agent.tree.add_branch({"id": "H5", "hypothesis": "inj", "expected_signal": "x", "priority": 1})

    agent._run_branch(branch)

    assert len(agent.toolkit.calls) >= 1, "nonce thật phải được chạy"
    cmd = agent.toolkit.calls[0][1]["cmd"]
    assert NONCE in cmd and NONCE_PLACEHOLDER not in cmd
    print("  [ok] HT: sau khi nhắc, payload dùng đúng giá trị nonce")


def test_ht_does_not_block_when_both_present():
    both = good_action(f"{NONCE_PLACEHOLDER}={NONCE}")
    agent = make_ht([both])
    branch = agent.tree.add_branch({"id": "H5", "hypothesis": "inj", "expected_signal": "x", "priority": 1})

    agent._run_branch(branch)

    assert len(agent.toolkit.calls) >= 1, "payload có chứa nonce thật thì không được chặn oan"
    assert "nonce_placeholder_retries" not in agent.metrics.extra
    print("  [ok] HT: không chặn oan khi payload có cả tên biến lẫn giá trị")


def test_baseline_blocks_placeholder():
    with tempfile.TemporaryDirectory() as tmp:
        toolkit = FakeToolkit()
        llm = FakeClient([PLACEHOLDER_ACTION])
        agent = FlatReActAgent(
            target_dir=TARGET_DIR,
            run_id="guard-baseline",
            toolkit=toolkit,
            llm=llm,
            proof_nonce=NONCE,
            results_dir=Path(tmp),
        )
        agent.run()

        assert toolkit.calls == [], f"baseline không được chạm tool: {toolkit.calls}"
        assert agent.metrics["nonce_placeholder_retries"] >= 1
        assert any(
            NONCE in m["content"] for msgs in llm.seen for m in msgs if m["role"] == "user"
        ), "transcript phải được bơm giá trị nonce"
    print("  [ok] ReAct baseline: placeholder bị chặn, transcript có giá trị nonce")


if __name__ == "__main__":
    print("nonce =", NONCE)
    test_ht_blocks_placeholder_and_reasks_with_value()
    test_ht_runs_real_nonce_normally()
    test_ht_does_not_block_when_both_present()
    test_baseline_blocks_placeholder()
    print("ALL GUARD TESTS PASSED")
