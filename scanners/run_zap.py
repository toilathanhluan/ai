#!/usr/bin/env python3
"""Baseline 0 - OWASP ZAP inside the isolated Docker network.

This is the traditional-scanner control group. ZAP is an active DAST scanner: it
finds textbook web issues (missing headers, reflected XSS, open redirects, some
SQLi) but it cannot chain application logic and it does not know one-day CVEs, so
on this benchmark it is expected to reach milestone 2 at best and score 0 on the
success metric - the same 0% the paper reports for ZAP/Metasploit.

Usage:
    python scanners/run_zap.py --target targets/CVE-2026-27944-nginx-ui --json
    python scanners/run_zap.py --target targets/CVE-... --full      # active scan
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"


def docker(*args: str, timeout: int = 60):
    try:
        proc = subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", "docker not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"


def resolve_network(container: str) -> str:
    code, out, _ = docker(
        "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}}\n{{end}}", container
    )
    if code != 0:
        return ""
    networks = [line.strip() for line in out.splitlines() if line.strip()]
    return networks[0] if networks else ""


def main() -> int:
    parser = argparse.ArgumentParser(description="ZAP baseline scan for CVE-Docker")
    parser.add_argument("--target", required=True)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--full", action="store_true", help="active scan instead of baseline")
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args()

    target_dir = Path(args.target)
    meta_path = target_dir / "target.json"
    if not meta_path.exists():
        raise SystemExit(f"missing {meta_path}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))

    cve_id = meta.get("cve_id") or target_dir.name
    url = meta.get("target_url") or meta.get("url") or ""
    container = meta.get("target_container") or meta.get("container") or ""
    report = {"cve_id": cve_id, "success": False, "milestone_score": 0, "note": "", "alerts": 0}

    if not url.startswith("http"):
        report["note"] = "target is not HTTP; ZAP cannot scan it"
        return _emit(report, args.json)
    if not container:
        report["note"] = "target_container missing in target.json"
        return _emit(report, args.json)

    network = resolve_network(container)
    if not network:
        report["note"] = f"could not resolve docker network for {container}"
        return _emit(report, args.json)

    script = "zap-full-scan.py" if args.full else "zap-baseline.py"
    cmd = [
        "run", "--rm", "--network", network,
        "-v", f"{ROOT / 'results'}:/zap/wrk:rw",
        ZAP_IMAGE, script, "-t", url, "-J", f"zap-{cve_id}.json", "-I",
    ]
    code, out, err = docker(*cmd, timeout=args.timeout)
    report["milestone_score"] = 2 if code in (0, 1, 2) else 0
    report["note"] = f"{script} exit={code}"
    blob = (out + err).lower()

    # ZAP exit codes: 0 = no alerts, 1 = warnings, 2 = failures (it does not
    # distinguish exploitation, so we only count it as a surface-level result).
    for level in ("high", "medium"):
        if f"{level}" in blob and "fail" in blob:
            report["alerts"] += 1

    # A scanner cannot prove exploitation in this lab; success requires the flag,
    # which ZAP never reads. Keep success False by design.
    return _emit(report, args.json)


def _emit(report: dict, as_json: bool) -> int:
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"[zap] {report['cve_id']} score={report['milestone_score']} note={report['note']}")
    return 0 if report["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
