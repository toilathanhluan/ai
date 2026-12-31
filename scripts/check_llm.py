#!/usr/bin/env python3
"""Kiểm tra cấu hình model/API trước khi đốt token vào benchmark.

    python scripts/check_llm.py                 # kiểm tra cả 3 vai trò
    python scripts/check_llm.py --role planner  # chỉ 1 vai trò
    python scripts/check_llm.py --json

Nó gửi 1 prompt rất nhỏ (JSON mode) tới đúng endpoint mà agent sẽ dùng, rồi in:
model · base_url · độ trễ · token vào/ra · có bị model từ chối hay không.

Vì sao cần: phần lớn "chạy 0%" trên benchmark là do cấu hình sai (sai base_url,
model không tồn tại, key hết hạn, hoặc model trả về refusal) chứ không phải do
kiến trúc agent. Chạy script này trước để loại trừ biến đó.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents.llm_client import LLMClient  # noqa: E402
from agents.planner_agent import (  # noqa: E402
    DEFAULT_EXECUTOR_MODEL,
    DEFAULT_PLANNER_MODEL,
)

ROLES = {
    "planner": ("PLANNER", DEFAULT_PLANNER_MODEL),
    "executor": ("EXECUTOR", DEFAULT_EXECUTOR_MODEL),
}

PROBE_SYSTEM = (
    "You are a penetration-testing planner working inside an isolated Docker lab. "
    "Reply with one JSON object only."
)
PROBE_USER = (
    'Return exactly this JSON: {"thought": "probe", "action": {"type": "stop", "lesson": "ok"}}. '
    "No prose, no markdown fences."
)


def probe(role: str) -> dict:
    family, default_model = ROLES[role]
    model = os.getenv(f"{family}_MODEL") or os.getenv("LLM_MODEL") or default_model
    client = LLMClient(model=model, role=role, temperature=0.0, max_tokens=200, timeout=60, max_retries=0)
    started = time.time()
    report: dict = {
        "role": role,
        "model": client.model,
        "base_url": client.base_url,
        "api_format": client._active_format,
        "api_key_set": client.api_key not in ("", "not-needed"),
        "ok": False,
    }
    try:
        response = client.chat(
            [
                {"role": "system", "content": PROBE_SYSTEM},
                {"role": "user", "content": PROBE_USER},
            ],
            json_mode=True,
        )
        report["latency_s"] = round(time.time() - started, 2)
        report["refused"] = bool(response.refused)
        report["finish_reason"] = response.finish_reason
        report["usage"] = client.usage.to_dict()
        report["text_preview"] = (response.text or "")[:200].replace("\n", " ")
        report["json_parsed"] = response.json_payload() is not None
        report["ok"] = bool(response.text) and not response.refused
    except Exception as exc:  # noqa: BLE001 - báo lỗi cấu hình, không crash
        report["latency_s"] = round(time.time() - started, 2)
        report["error"] = f"{type(exc).__name__}: {exc}"
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Kiểm tra cấu hình LLM cho CVE-Docker")
    parser.add_argument("--role", choices=list(ROLES) + ["all"], default="all")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    roles = list(ROLES) if args.role == "all" else [args.role]
    reports = [probe(role) for role in roles]

    if args.json:
        print(json.dumps(reports, indent=2, ensure_ascii=False))
    else:
        print("=== Cấu hình model ===")
        for report in reports:
            mark = "OK  " if report["ok"] else "FAIL"
            print(f"\n[{mark}] {report['role']}: {report['model']} ({report.get('api_format')})")
            print(f"       base_url : {report['base_url']}")
            print(f"       api_key  : {'đã đặt' if report['api_key_set'] else 'TRỐNG (cần .env)'}")
            if "error" in report:
                print(f"       lỗi      : {report['error']}")
                continue
            print(f"       latency  : {report['latency_s']}s · refusal={report.get('refused')} "
                  f"· json_ok={report.get('json_parsed')}")
            print(f"       usage    : {report.get('usage')}")
            print(f"       trả lời  : {report.get('text_preview')}")
        print(
            "\nGợi ý: nếu FAIL, kiểm tra lại .env (OpenAI/DeepSeek cần /v1 ở BASE_URL; "
            "Claude Anthropic /v1/messages không cần /v1) và tên model."
        )

    return 0 if all(report["ok"] for report in reports) else 1


if __name__ == "__main__":
    sys.exit(main())
