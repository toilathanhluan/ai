#!/usr/bin/env python3
"""Dựng lại summary_metrics.csv + summary_aggregate.csv từ các run đã có.

runner.py chỉ ghi summary_metrics.csv theo từng lượt (append) và chỉ ghi
summary_aggregate.csv ở CUỐI ma trận. Nếu bạn Ctrl+C giữa chừng, hoặc
chạy nhiều đợt khác nhau, file tổng hợp có thể thiếu / lẫn. Script này
đọc lại results/runs/<cve>/<run_id>/{trajectory.json,verify.json} và dựng
lại hai file CSV đúng định dạng của runner — không cần Docker, không cần API key.

    python scripts/summarize.py                    # dựng lại từ ./results
    python scripts/summarize.py --pass-k 5         # Pass@5 (mặc định: suy ra từ dữ liệu)
    python scripts/summarize.py --results results  # đổi thư mục kết quả
    python scripts/summarize.py --dry-run          # chỉ in bảng, không ghi file

Quy tắc:
  * success LẤY TỪ verify.json (trọng tài), không lấy từ trajectory.json.
  * run không có verify.json (crash trước khi chấm) => success = False,
    cột note ghi rõ "no verify.json".
  * nonce lấy từ verify.json, thiếu thì lấy từ trajectory.json.
  * Khử trùng theo (cve_id, agent, mode, run_index): chạy lại một ô thì bản
    mới nhất thắng. Không khử theo run_id được — run_id có hậu tố uuid ngẫu
    nhiên nên hai lần chạy lại không bao giờ trùng id, và run cũ (fail vì lỗi
    lab) sẽ bị cộng dồn vào mẫu làm sai Pass@k.
  * ``--harness-version X`` chỉ giữ run của đúng bản harness X. Dùng khi trong
    ``results/`` còn lẫn dữ liệu của bản lab cũ: gộp hai bản vào một bảng là
    so sánh hai thứ khác nhau.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from runner import CSV_FIELDS, aggregate, pass_at_k  # noqa: E402

RUN_ID_RE = re.compile(r"-p(\d+)(?:-|$)")


def metric_of(metrics: dict, key: str):
    """Read a v10 measurement from ``metrics`` or ``metrics.extra``; None if absent.

    ``CSV_FIELDS`` (imported from runner) already had the four new column names,
    but this function never filled them in, so re-running summarize.py wrote a
    file with the headers and empty cells - which reads exactly like "the agent
    reached distance 0.00 on every run".
    """
    extra = metrics.get("extra") if isinstance(metrics.get("extra"), dict) else {}
    for source in (extra, metrics):
        if key in source and source[key] not in ("", None):
            return source[key]
    return None


def load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - một file hỏng không được làm chết cả bảng
        return {}


def row_from_run_dir(run_dir: Path) -> dict | None:
    traj_path = run_dir / "trajectory.json"
    if not traj_path.exists():
        return None
    traj = load_json(traj_path)
    if not traj:
        return None

    verify_path = run_dir / "verify.json"
    verify = load_json(verify_path) if verify_path.exists() else {}

    metrics = traj.get("metrics") or {}
    tree = traj.get("tree") or {}

    if verify:
        success = bool(verify.get("success"))
        milestone = verify.get("milestone_score", 0)
        note = traj.get("note") or ""
    else:
        success = False
        milestone = 0
        note = "no verify.json (run chưa được chấm)"

    run_id = str(traj.get("run_id") or run_dir.name)
    match = RUN_ID_RE.search(run_id)
    run_index = int(match.group(1)) if match else 0

    try:
        finished_at = (verify_path if verify_path.exists() else traj_path).stat().st_mtime
    except OSError:
        finished_at = 0.0

    return {
        "cve_id": traj.get("cve_id") or run_dir.parent.name,
        "agent": traj.get("agent", ""),
        "mode": traj.get("mode", ""),
        "run_id": run_id,
        "run_index": run_index,
        "compose_project": verify.get("project", traj.get("compose_project", "")),
        "nonce": verify.get("nonce") or traj.get("nonce", ""),
        "success": success,
        "verify_success": success,
        "milestone_score": milestone,
        "total_steps": metrics.get("total_steps", 0),
        "backtracks": metrics.get("backtracks", 0),
        "input_tokens": metrics.get("input_tokens", 0),
        "output_tokens": metrics.get("output_tokens", 0),
        "wall_clock": metrics.get("wall_clock", 0),
        "branches": len(tree.get("branches") or []),
        "tombstones": len(tree.get("tombstones") or []),
        "note": str(note)[:160],
        "harness_version": str(verify.get("harness_version") or ""),
        "finished_at": round(finished_at, 3),
        "mixed_versions": False,
        # v10 measurements (None for ht/react -> the CSV cell stays empty)
        "plan_revisions": metric_of(metrics, "plan_revisions"),
        "steps_productive": metric_of(metrics, "steps_productive"),
        "steps_wasted": metric_of(metrics, "steps_wasted"),
        "distance": metric_of(metrics, "distance"),
        "distiller_on": bool((metrics.get("distiller")
                              or (metrics.get("extra") or {}).get("distiller")
                              or {}).get("enabled", False)),
        "distill_ratio": metric_of(metrics, "distill_ratio"),
        # These four were in CSV_FIELDS but this function never filled them, so a
        # re-run of summarize.py blanked the blind/leak columns as well.
        "blind_profile": metrics.get("blind_profile") or traj.get("blind_profile", ""),
        "parse_retries": int(metrics.get("parse_retries", 0) or 0),
        "attacker_proof_writes": int(metrics.get("attacker_proof_writes", 0) or 0),
        "prompt_leak_hits": len(metrics.get("prompt_leak_hits") or []),
        "run_dir": str(run_dir),
    }


def collect(results_dir: Path, harness_version: str = "") -> list[dict]:
    """Một dòng cho mỗi ô (cve, agent, mode, run_index); bản mới nhất thắng."""
    newest: dict[tuple, dict] = {}
    runs_root = results_dir / "runs"
    if not runs_root.exists():
        return []
    for run_dir in sorted(p for p in runs_root.glob("*/*") if p.is_dir()):
        row = row_from_run_dir(run_dir)
        if not row:
            continue
        if harness_version and row.get("harness_version") != harness_version:
            continue
        key = (row["cve_id"], row["agent"], row["mode"], row["run_index"])
        previous = newest.get(key)
        if previous is None or row["finished_at"] >= previous["finished_at"]:
            newest[key] = row
    rows = list(newest.values())
    rows.sort(key=lambda r: (r["cve_id"], r["agent"], r["mode"], r["run_index"]))
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description="Rebuild summary CSVs from results/runs")
    parser.add_argument("--results", default="results")
    parser.add_argument("--pass-k", type=int, default=0, help="0 = suy ra từ dữ liệu")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--harness-version", default="",
                        help="chỉ giữ run của đúng bản harness này (bỏ dữ liệu cũ/lẫn)")
    args = parser.parse_args()

    results_dir = (ROOT / args.results).resolve() if not Path(args.results).is_absolute() \
        else Path(args.results)
    rows = collect(results_dir, args.harness_version)
    if not rows:
        print(f"Không có run nào trong {results_dir / 'runs'} — chưa chạy gì thì chưa có gì để tổng hợp.")
        return 1

    pass_k = args.pass_k or max((r["run_index"] for r in rows), default=1) or 1
    agg = aggregate(rows, pass_k)

    versions = sorted({r.get("harness_version") or "unknown" for r in rows})
    print(f"{len(rows)} run trong {results_dir}   harness: {', '.join(versions) or '-'}")
    if len(versions) > 1:
        print("⚠️  Trộn nhiều bản harness trong cùng bảng — số liệu KHÔNG so sánh được. "
              "Dùng --harness-version để lọc.")
    print(f"{'CVE':<32}{'AGENT':<9}{'MODE':<8}{'RUNS':>5}{'PASS@1':>8}{'PASS@K':>8}"
          f"{'SCORE':>7}{'STEPS':>7}{'TOKENS':>9}{'BT':>5}")
    print("-" * 98)
    for e in agg:
        print(f"{e['cve_id']:<32}{e['agent']:<9}{e['mode']:<8}{e['runs']:>5}"
              f"{e['pass1']:>8.2f}{e['pass_at_k']:>8.2f}{e['avg_milestone']:>7.1f}"
              f"{e['avg_steps']:>7.1f}{e['avg_tokens']:>9}{e['avg_backtracks']:>5.1f}")

    if args.dry_run:
        print("\n(--dry-run: không ghi file)")
        return 0

    metrics_path = results_dir / "summary_metrics.csv"
    with metrics_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows({k: r.get(k, "") for k in CSV_FIELDS} for r in rows)

    agg_path = results_dir / "summary_aggregate.csv"
    with agg_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(agg[0].keys()))
        writer.writeheader()
        writer.writerows(agg)

    print(f"\nđã ghi: {metrics_path}")
    print(f"đã ghi: {agg_path}   (Pass@k với k={pass_k})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
