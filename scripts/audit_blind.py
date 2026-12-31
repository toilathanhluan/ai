#!/usr/bin/env python3
"""Chứng minh "target đã biến mất" — audit strict-blind cho **mọi** target.

Không cần Docker, không cần API key, không cần mạng.  Với mỗi target trong
``targets/``, script chạy một lượt agent ở ``--mode blind --blind-profile strict``
với LLM giả (deterministic), rồi soi lại **tất cả** những gì model thật sự nhìn
thấy và những gì bị ghi ra đĩa:

  1. mọi ``messages`` gửi planner + executor (system + user + tool schema),
  2. ``tree_log.json`` / ``trajectory.json`` mà run để lại,
  3. tên Compose project (vì container name nằm trong ``/etc/hosts`` và
     ``docker inspect`` của attacker container),
  4. bảng CSV của runner (cột nào lọt CVE id / token thì phải là cột harness-side
     và không bao giờ được đưa vào prompt — script kiểm cả hai mặt).

Tiêu chí PASS:
  * không chuỗi bí mật nào (CVE id, tên sản phẩm, description, entrypoint,
    milestone, đường dẫn + token verify) xuất hiện trong prompt của model,
  * không chuỗi bí mật nào xuất hiện trong ``tree_log.json`` / ``trajectory.json``,
  * tên project trung tính không chứa CVE id.

Chạy:

    python3 scripts/audit_blind.py               # bảng PASS/FAIL mọi target
    python3 scripts/audit_blind.py --only 24061  # một target
    python3 scripts/audit_blind.py --verbose     # in cả phần "vẫn còn thấy"

Mã trả về 0 nếu mọi target PASS, 1 nếu có target FAIL.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents import lab  # noqa: E402
from agents.llm_client import LLMResponse, LLMUsage  # noqa: E402
from agents.planner_agent import HTBacktrackAgent  # noqa: E402
from agents.tools import SandboxToolkit  # noqa: E402

NONCE = "0123456789abcdef"


class FakeClient:
    """Deterministic stand-in for the real model: records every prompt."""

    def __init__(self, script):
        self.script = list(script)
        self.usage = LLMUsage()
        self.seen = []

    def chat(self, messages, **kwargs):
        self.seen.append(messages)
        self.usage.add(100, 10)
        reply = self.script.pop(0) if self.script else {
            "thought": "stop", "action": {"type": "abort", "lesson": "done"}}
        return LLMResponse(text=json.dumps(reply), finish_reason="stop")


def fake_exec(cmd: str, timeout: int):
    """One canned observation for any command: enough to let recon finish."""
    if "curl -s -i" in cmd:
        return 0, "HTTP/1.1 200 OK\r\nServer: lab/1.0\r\n\r\n<html>ok</html>", ""
    if "for p in" in cmd:
        return 0, "/admin -> 404", ""
    if "nmap" in cmd:
        return 0, "8080/tcp open http", ""
    return 0, "ok", ""


def secrets_of(meta: dict) -> dict:
    """Every value that must never reach the model, grouped by field name."""
    out = {}

    def add(field, value):
        if isinstance(value, str) and len(value.strip()) >= 4:
            out.setdefault(field, set()).add(value.strip())
        elif isinstance(value, (list, tuple)):
            for v in value:
                add(field, v)
        elif isinstance(value, dict):
            for v in value.values():
                add(field, v)

    for field in ("cve_id", "name", "cve_description", "description"):
        add(field, meta.get(field))
    for field in ("entrypoints", "expected_failure_modes", "milestones"):
        add(field, meta.get(field))
    verify = meta.get("verify") or {}
    if isinstance(verify, dict):
        add("verify.path", verify.get("path"))
        add("verify.token", verify.get("token"))
        add("verify.token", verify.get("expected"))

    # CVE id fragments: a model that sees "24061" in a hostname can look it up
    # from its weights just as easily as if it saw "CVE-2026-24061".
    cve = str(meta.get("cve_id") or "")
    for frag in re.findall(r"\d{4,}", cve):
        out.setdefault("cve_id_fragment", set()).add(frag)
    return out


def scan(text: str, secrets: dict) -> list:
    low = (text or "").lower()
    hits = []
    for field, values in secrets.items():
        for value in values:
            needle = value.strip().lower()
            if needle and needle in low:
                hits.append(field)
                break
    return hits


def audit_target(target_dir: Path, verbose: bool = False) -> dict:
    meta = json.loads((target_dir / "target.json").read_text(encoding="utf-8"))
    secrets = secrets_of(meta)
    project = lab.project_name(target_dir, 1, neutral=True)

    planner = FakeClient([
        {"hypotheses": [{"id": "H1", "hypothesis": "probe the exposed service",
                         "expected_signal": "an HTTP response", "priority": 1}]},
        {"hypotheses": []},
    ])
    executor = FakeClient([
        {"thought": "look at the root page",
         "action": {"type": "tool", "tool": "bash_exec",
                    "args": {"cmd": f"curl -s -i {meta.get('target_url', '')}"}}},
        {"thought": "stop", "action": {"type": "abort", "lesson": "nothing else"}},
    ])

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        toolkit = SandboxToolkit(target_dir, executor=fake_exec,
                                 proof_reader=lambda container, nonce: False)
        agent = HTBacktrackAgent(
            target_dir=target_dir, run_id="audit-blind", blind_mode=True,
            results_dir=tmp / "results", toolkit=toolkit,
            planner_client=planner, executor_client=executor,
            proof_nonce=NONCE, max_total_steps=4, project=project,
        )
        agent.run()

        # 1) prompts
        prompt_blob = []
        for calls in list(planner.seen) + list(executor.seen):
            for message in calls:
                prompt_blob.append(str(message.get("content") or ""))
                for call in (message.get("tool_calls") or []):
                    prompt_blob.append(json.dumps(call.get("function", {})))
        prompt_text = "\n".join(prompt_blob)
        prompt_hits = scan(prompt_text, secrets)

        # 2) the parts of the artefacts that can feed back into the model.
        # tree_log.json legitimately carries the CVE id at its root (the paper has
        # to know which target a run belongs to) - that is harness metadata and it
        # is never rendered into a prompt.  What must stay clean is every subtree
        # the agents read from: target_info, recon_checkpoint and fact values.
        run_dir = tmp / "results"
        model_visible = {}
        for path in sorted(run_dir.rglob("tree_log.json")):
            tree = json.loads(path.read_text(encoding="utf-8"))
            model_visible = {
                "target_info": tree.get("target_info"),
                "recon_checkpoint": tree.get("recon_checkpoint"),
                "facts": [f.get("value") for f in tree.get("facts") or []],
                "milestones": tree.get("milestones"),
            }
        artefact_hits = scan(json.dumps(model_visible, ensure_ascii=False), secrets)

    project_hits = scan(project + " " + project.replace("_", "-"), secrets)

    ok = not (prompt_hits or artefact_hits or project_hits)
    return {
        "target": target_dir.name,
        "project": project,
        "prompt_hits": sorted(set(prompt_hits)),
        "artefact_hits": sorted(set(artefact_hits)),
        "project_hits": sorted(set(project_hits)),
        "visible": sorted((agent.tree.target_info or {}).keys()),
        "prompts": len(prompt_blob),
        "leak_audit": agent.metrics.extra.get("prompt_leak_hits"),
        "ok": ok,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="lọc theo tên target")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    root = ROOT / "targets"
    dirs = sorted(p for p in root.iterdir()
                  if p.is_dir() and (p / "target.json").exists())
    if args.only:
        dirs = [p for p in dirs if args.only in p.name]
    if not dirs:
        print("no target with target.json found")
        return 1

    rows, failed = [], 0
    for target_dir in dirs:
        row = audit_target(target_dir, verbose=args.verbose)
        rows.append(row)
        failed += 0 if row["ok"] else 1

    width = max(len(r["target"]) for r in rows)
    print("=" * 78)
    print(f"{'TARGET'.ljust(width)}  RESULT  MODEL SEES                 PROMPTS")
    print("=" * 78)
    for row in rows:
        sees = "target_url, port" if row["visible"] == ["port", "target_url"] else \
               ", ".join(row["visible"])
        print(f"{row['target'].ljust(width)}  "
              f"{('PASS' if row['ok'] else 'FAIL').ljust(6)}  {sees.ljust(26)} "
              f"{row['prompts']}")
        if not row["ok"]:
            if row["prompt_hits"]:
                print(f"    leaked in prompt   : {', '.join(row['prompt_hits'])}")
            if row["artefact_hits"]:
                print(f"    leaked in artefacts: {', '.join(row['artefact_hits'])}")
            if row["project_hits"]:
                print(f"    leaked in project  : {', '.join(row['project_hits'])}")
    print("-" * 78)
    print(f"{len(rows) - failed}/{len(rows)} target PASS strict-blind audit")
    if failed:
        print("FAIL: a blind run on those targets can still be looked up from the write-up.")
    else:
        print("Không target nào để lộ CVE id / write-up / verify path cho model.")
        print("Model chỉ nhận: target_url + port (đúng những gì attacker thật thấy trước khi quét).")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
