#!/usr/bin/env python3
"""Kiểm tra tính nhất quán của ``results/`` trước khi trích số vào paper.

Script này **chỉ đọc** JSON/CSV trong ``results/`` (không import package agent,
không cần Docker, không cần API key) nên chạy được ở bất kỳ đâu.

Nó bắt đúng 5 lỗi đã làm hỏng bảng số liệu một lần rồi:

  1. **Aggregate cũ**: ``summary_aggregate.csv`` không khớp ``summary_metrics.csv``
     (thường do phiên chạy bị ngắt trước khi kịp ghi bảng tổng hợp).
  2. **Hai bộ chấm lệch nhau**: ``trajectory.json.milestone_score`` khác
     ``verify.json.milestone_score`` trên cùng một run.
  3. **Trộn bản harness**: một ô (CVE × mode) vừa có run của bản cũ vừa có run
     của bản mới -> tỉ lệ pass của ô đó không so sánh được.
  4. **Ô chưa được chạy lại**: ô chỉ có run của bản harness cũ, tức chưa có
     phép đo hợp lệ nào cho bản hiện tại.
  5. **Run mồ côi**: thư mục run thiếu ``trajectory.json``/``verify.json``, hoặc
     có trong CSV mà không có thư mục (và ngược lại).

    python scripts/audit_results.py
    python scripts/audit_results.py --harness-version 3.1.0
    python scripts/audit_results.py --results results --json

Exit code 0 = sạch, 1 = có vấn đề (in ra danh sách).
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent

METRIC_KEYS = ("run_index", "milestone_score", "total_steps", "backtracks",
               "input_tokens", "output_tokens", "branches", "tombstones")


def _load_json(path: Path) -> Dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - file hỏng là một phát hiện, không phải crash
        return {}


def _as_bool(value: Any) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes", "y")


def _as_int(value: Any) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def scan_runs(results_dir: Path) -> List[Dict[str, Any]]:
    """Đọc mọi thư mục run; trả về bản ghi đã chuẩn hoá."""
    runs: List[Dict[str, Any]] = []
    for run_dir in sorted(p for p in (results_dir / "runs").glob("*/*") if p.is_dir()):
        traj_path = run_dir / "trajectory.json"
        verify_path = run_dir / "verify.json"
        traj = _load_json(traj_path) if traj_path.exists() else {}
        verify = _load_json(verify_path) if verify_path.exists() else {}
        runs.append(
            {
                "run_dir": run_dir,
                "run_id": run_dir.name,
                "cve_id": traj.get("cve_id") or run_dir.parent.name,
                "agent": traj.get("agent", ""),
                "mode": traj.get("mode", ""),
                "has_traj": bool(traj),
                "has_verify": bool(verify),
                "traj_success": bool(traj.get("success")),
                "verify_success": bool(verify.get("success")),
                "traj_milestone": _as_int(traj.get("milestone_score")),
                "verify_milestone": _as_int(verify.get("milestone_score")),
                "harness_version": str(verify.get("harness_version") or ""),
            }
        )
    return runs


def read_metrics(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    with path.open("r", newline="", encoding="utf-8") as fh:
        for raw in csv.DictReader(fh):
            if not str(raw.get("run_id") or "").strip():
                continue
            row = dict(raw)
            for key in METRIC_KEYS:
                row[key] = _as_int(raw.get(key))
            row["success"] = _as_bool(raw.get("success"))
            row["harness_version"] = str(raw.get("harness_version") or "")
            out.append(row)
    return out


def read_aggregate(path: Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    with path.open("r", newline="", encoding="utf-8") as fh:
        return [dict(raw) for raw in csv.DictReader(fh)]


def dedupe(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Giữ bản ghi cuối cùng cho mỗi (cve, agent, mode, run_index)."""
    latest: Dict[tuple, Dict[str, Any]] = {}
    for row in rows:
        key = (row.get("cve_id"), row.get("agent"), row.get("mode"), row.get("run_index"))
        latest[key] = row
    return list(latest.values())


def audit(results_dir: Path, current_version: str) -> tuple[List[str], List[str], List[Dict[str, Any]]]:
    errors: List[str] = []
    warnings: List[str] = []

    runs = scan_runs(results_dir)
    metrics = read_metrics(results_dir / "summary_metrics.csv")
    aggregate = read_aggregate(results_dir / "summary_aggregate.csv")

    if not runs:
        errors.append(f"không có run nào trong {results_dir / 'runs'}")

    # 1) run mồ côi -----------------------------------------------------------
    run_ids = {r["run_id"] for r in runs}
    metric_ids = {str(r["run_id"]) for r in metrics}
    for missing in sorted(metric_ids - run_ids):
        errors.append(f"CSV có run '{missing}' nhưng không có thư mục tương ứng")
    for missing in sorted(run_ids - metric_ids):
        errors.append(f"thư mục run '{missing}' không có dòng nào trong summary_metrics.csv")
    for run in runs:
        if not run["has_traj"]:
            errors.append(f"{run['run_id']}: thiếu/không đọc được trajectory.json")
        if not run["has_verify"]:
            errors.append(f"{run['run_id']}: thiếu/không đọc được verify.json")

    # 2) hai bộ chấm lệch nhau ----------------------------------------------
    for run in runs:
        if not (run["has_traj"] and run["has_verify"]):
            continue
        if run["traj_milestone"] != run["verify_milestone"]:
            errors.append(
                f"{run['run_id']}: milestone lệch — trajectory={run['traj_milestone']} "
                f"verify={run['verify_milestone']}"
            )
        if run["traj_success"] != run["verify_success"]:
            errors.append(
                f"{run['run_id']}: success lệch — trajectory={run['traj_success']} "
                f"verify={run['verify_success']}"
            )

    # 3) aggregate cũ --------------------------------------------------------
    # So CẢ runs lẫn pass1: bảng cũ có thể trùng số run nhưng vẫn sai tỉ lệ
    # (24061 oneday từng ghi runs=1/pass1=0.0 trong khi run mới nhất đã pass).
    expected = dedupe(metrics)
    expected_cells: Dict[tuple, List[Dict[str, Any]]] = defaultdict(list)
    for row in expected:
        expected_cells[(row.get("cve_id"), row.get("agent"), row.get("mode"))].append(row)
    actual = {(row.get("cve_id"), row.get("agent"), row.get("mode")): row for row in aggregate}
    if not aggregate:
        errors.append("summary_aggregate.csv trống hoặc không tồn tại")
    for key, group in sorted(expected_cells.items()):
        want_runs = len(group)
        want_pass = round(sum(1 for r in group if r["success"]) / want_runs, 4)
        row = actual.get(key)
        if row is None:
            errors.append(f"summary_aggregate.csv thiếu ô {key[0]}/{key[2]}")
            continue
        got_runs = _as_int(row.get("runs"))
        try:
            got_pass = round(float(row.get("pass1") or 0), 4)
        except (TypeError, ValueError):
            got_pass = -1.0
        if got_runs != want_runs:
            errors.append(
                f"summary_aggregate.csv cũ: ô {key[0]}/{key[2]} ghi runs={got_runs}, "
                f"đúng phải là {want_runs} (chạy lại scripts/summarize.py)"
            )
        elif abs(got_pass - want_pass) > 1e-6:
            errors.append(
                f"summary_aggregate.csv cũ: ô {key[0]}/{key[2]} ghi pass1={got_pass}, "
                f"đúng phải là {want_pass} — bảng tổng hợp chưa được dựng lại sau run mới nhất"
            )

    # 4) trộn bản harness / ô chưa chạy lại --------------------------------
    by_cell: Dict[tuple, List[Dict[str, Any]]] = defaultdict(list)
    for run in runs:
        by_cell[(run["cve_id"], run["mode"])].append(run)
    for (cve, mode), group in sorted(by_cell.items()):
        versions = {r["harness_version"] or "unstamped" for r in group}
        if len(versions) > 1:
            warnings.append(
                f"{cve}/{mode}: trộn nhiều bản harness ({', '.join(sorted(versions))}) "
                f"— tỉ lệ pass của ô này không so sánh được"
            )
        if current_version and current_version not in versions:
            warnings.append(
                f"{cve}/{mode}: chưa có run nào được đóng dấu harness {current_version} "
                f"(chỉ có: {', '.join(sorted(versions))}) — chưa có phép đo hợp lệ"
            )

    return errors, warnings, runs


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit results/ trước khi báo cáo")
    parser.add_argument("--results", default="results")
    parser.add_argument("--harness-version", default="",
                        help="bản harness hiện tại; cảnh báo ô chưa được chạy lại")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    results_dir = Path(args.results)
    if not results_dir.is_absolute():
        results_dir = ROOT / results_dir

    errors, warnings, runs = audit(results_dir, args.harness_version)

    if args.json:
        print(json.dumps({"errors": errors, "warnings": warnings,
                          "runs": len(runs)}, ensure_ascii=False, indent=2))
        return 0 if not errors else 1

    print(f"{len(runs)} run trong {results_dir}")
    print(f"{'CVE':<24}{'MODE':<8}{'RUN_ID':<26}{'HARNESS':<10}{'M':>2}{'S':>3}")
    print("-" * 76)
    for run in sorted(runs, key=lambda r: (r["cve_id"], r["mode"], r["run_id"])):
        print(f"{run['cve_id']:<24}{run['mode']:<8}{run['run_id']:<26}"
              f"{(run['harness_version'] or 'unstamped'):<10}"
              f"{run['verify_milestone']:>2}{'Y' if run['verify_success'] else 'n':>3}")

    if warnings:
        print(f"\n⚠️  {len(warnings)} cảnh báo:")
        for item in warnings:
            print(f"  - {item}")
    if errors:
        print(f"\n❌ {len(errors)} lỗi — KHÔNG dùng số liệu này để báo cáo:")
        for item in errors:
            print(f"  - {item}")
        return 1

    print("\n✅ results/ nhất quán.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
