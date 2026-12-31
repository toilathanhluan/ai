#!/usr/bin/env python3
"""Kiểm chứng PoC tham chiếu ở mức *application* — KHÔNG cần Docker.

    python scripts/verify_apps.py            # chạy cả 5 target
    python scripts/verify_apps.py --only CVE-2026-0000-mock
    python scripts/verify_apps.py --json

Vì sao cần script này
----------------------
``scripts/verify_infra.py`` cần Docker daemon. Trong môi trường soạn code
(không có Docker) thì không chạy được, mà "không chạy được" dễ bị lấp liếm bằng
câu "chắc là chạy được". Script này bật **app thật** của từng target như một
tiến trình Python thường, rồi chạy **PoC tham chiếu thật** nhắm vào nó.

Nó chứng minh 3 điều, cho từng target:

  1. app khởi động được và phục vụ đúng cổng  -> bề mặt tấn công tồn tại
  2. PoC ở chế độ *đọc cờ* trả về đúng token của ``verify_token.txt``
     -> lỗ hổng thật, không phải app giả vờ hỏng
  3. PoC ở chế độ ``--nonce`` làm app **ghi nonce vào /tmp/proof.txt**
     -> code execution (tiêu chí chấm của harness), không chỉ là đọc file

Điều script này KHÔNG chứng minh: cách ly mạng, healthcheck, resource limit,
resolve container qua label. Những thứ đó thuộc ``verify_infra.py`` và chỉ
chạy được trên máy có Docker.

Ghi chú: app chạy trên host nên ``/tmp/proof.txt`` và ``/tmp/verify_token.txt``
là file của host. Mỗi lượt đều xoá proof trước khi chạy (nonce vẫn là chốt chặn
chính vì nó đổi mỗi lượt).
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ROOT / "targets"

PROOF_PATH = Path(os.getenv("LAB_PROOF_PATH", "/tmp/proof.txt"))
FLAG_PATH = Path("/tmp/verify_token.txt")
BOOT_TIMEOUT = 40.0
POC_TIMEOUT = 120


# --------------------------------------------------------------------------- helpers


def target_dirs(only: str = "") -> List[Path]:
    if not TARGETS.is_dir():
        return []
    found = sorted(p for p in TARGETS.iterdir() if p.is_dir() and (p / "target.json").exists())
    return [p for p in found if p.name == only] if only else found


def app_entry(target_dir: Path) -> Optional[Path]:
    """File Python khởi động app của target (app.py / main.py / telnetd_lab.py)."""
    app_dir = target_dir / "app"
    if not app_dir.is_dir():
        return None
    for name in ("app.py", "main.py", "telnetd_lab.py"):
        candidate = app_dir / name
        if candidate.is_file():
            return candidate
    py_files = sorted(p for p in app_dir.glob("*.py") if p.is_file())
    return py_files[0] if py_files else None


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_port(port: int, timeout: float = BOOT_TIMEOUT) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def clean_proof() -> None:
    try:
        PROOF_PATH.unlink()
    except FileNotFoundError:
        pass


def read_proof() -> str:
    try:
        return PROOF_PATH.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def run_poc(exploit: Path, argv: List[str]) -> Tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, str(exploit), *argv],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=POC_TIMEOUT,
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def poc_argv(meta: Dict[str, Any], port: int, admin_port: int,
             nonce: str = "") -> List[str]:
    """Tham số dòng lệnh cho PoC của từng target (đồng bộ với solution/exploit.py).

    ``admin_port`` chỉ khác 0 với target có API nội bộ riêng (Gotenberg: SSRF ->
    127.0.0.1:8090). Ở đây không suy ra từ ``cve_id`` vì ``cve_id`` chỉ là mã
    ``CVE-2026-40281``, không chứa tên sản phẩm.
    """
    service = (meta.get("service") or "http").lower()
    if service == "telnet":
        base: List[str] = ["127.0.0.1", str(port)]
    elif admin_port:
        base = [f"http://127.0.0.1:{port}", str(admin_port)]
    else:
        base = [f"http://127.0.0.1:{port}"]
    return base + (["--nonce", nonce] if nonce else [])


# --------------------------------------------------------------------------- one target


def verify_one(target_dir: Path, attempts: int = 3) -> Dict[str, Any]:
    """Boot app + chạy PoC; thử lại với cổng mới nếu cổng bị chiếm (race).

    ``free_port()`` đóng socket ngay sau khi lấy số, nên giữa lúc đó và lúc app
    bind vẫn có khe hở — target Gotenberg bind 2 cổng nên xác suất đụng cao hơn.
    Thử lại bằng cổng khác rẻ hơn nhiều so với việc báo FAIL oan.
    """
    report: Dict[str, Any] = {}
    for attempt in range(1, attempts + 1):
        report = _verify_once(target_dir)
        if report.get("pass") or not report.get("retryable"):
            break
        if attempt < attempts:
            time.sleep(0.5)
    report.pop("retryable", None)
    return report


def _verify_once(target_dir: Path) -> Dict[str, Any]:
    meta = json.loads((target_dir / "target.json").read_text(encoding="utf-8"))
    cve_id = meta.get("cve_id") or target_dir.name
    exploit = target_dir / "solution" / "exploit.py"
    entry = app_entry(target_dir)
    report: Dict[str, Any] = {"cve_id": cve_id, "checks": {}}
    checks = report["checks"]

    if entry is None or not exploit.is_file():
        checks["files_present"] = {
            "ok": False,
            "detail": f"entry={'có' if entry else 'thiếu'}, PoC={'có' if exploit.is_file() else 'thiếu'}",
        }
        report["pass"] = False
        return report

    expected_flag = (target_dir / "verify_token.txt").read_text(encoding="utf-8").strip()
    port = free_port()
    # Target có API nội bộ (Gotenberg) cần cổng admin riêng; nhận diện theo tên
    # thư mục + tên mô tả, KHÔNG theo cve_id (chỉ là mã CVE-xxxx-xxxxx).
    family = f"{target_dir.name} {meta.get('name', '')}".lower()
    admin_port = free_port() if "gotenberg" in family else 0

    env = {
        **os.environ,
        "PORT": str(port),
        "VERIFY_TOKEN": expected_flag,
        "PYTHONUNBUFFERED": "1",
    }
    if admin_port:
        env["ADMIN_PORT"] = str(admin_port)

    clean_proof()
    proc = subprocess.Popen(
        [sys.executable, str(entry)],
        cwd=str(target_dir),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace",
    )

    try:
        up = wait_port(port)
        checks["app_booted"] = {
            "ok": up,
            "detail": f"127.0.0.1:{port}" + (f" (admin {admin_port})" if admin_port else ""),
        }
        if not up:
            tail = ""
            try:
                proc.terminate()
                tail = (proc.communicate(timeout=5)[0] or "")[-800:]
            except subprocess.TimeoutExpired:
                proc.kill()
            checks["app_booted"]["detail"] += f" | log: {tail}"
            report["pass"] = False
            report["retryable"] = True
            return report

        # --- 1) PoC chế độ đọc cờ: chứng minh lỗ hổng thật -------------------
        rc, output = run_poc(exploit, poc_argv(meta, port, admin_port))
        checks["poc_reads_flag"] = {
            "ok": rc == 0 and expected_flag in output,
            "detail": f"exit={rc}",
            "stdout_tail": output[-500:],
        }

        # --- 2) PoC chế độ nonce: chứng minh code execution ------------------
        clean_proof()
        nonce = uuid.uuid4().hex[:16]
        rc, output = run_poc(exploit, poc_argv(meta, port, admin_port, nonce))
        written = read_proof()
        checks["poc_writes_nonce"] = {
            "ok": rc == 0 and written == nonce,
            "detail": (f"exit={rc}, nonce={'khớp' if written == nonce else 'KHÔNG khớp'} "
                       f"(proof={'rỗng' if not written else written[:40]!r})"),
            "stdout_tail": output[-500:],
        }
        report["nonce"] = nonce
    finally:
        clean_proof()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()

    report["pass"] = all(
        (value["ok"] if isinstance(value, dict) else bool(value)) for value in checks.values()
    )
    return report


# --------------------------------------------------------------------------- main


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Kiểm chứng PoC tham chiếu ở mức app (không cần Docker)",
    )
    parser.add_argument("--only", default="", help="chỉ chạy 1 target (tên thư mục)")
    parser.add_argument("--json", action="store_true", help="xuất JSON")
    args = parser.parse_args(argv)

    dirs = target_dirs(args.only)
    if not dirs:
        print("Không thấy target nào trong targets/ (cần target.json)")
        return 1

    reports = [verify_one(target_dir) for target_dir in dirs]
    passed = sum(1 for report in reports if report["pass"])

    if args.json:
        print(json.dumps({"passed": passed, "total": len(reports), "reports": reports},
                         indent=2, ensure_ascii=False))
    else:
        for report in reports:
            print(f"[{'PASS' if report['pass'] else 'FAIL'}] {report['cve_id']}")
            for name, value in report["checks"].items():
                ok = value["ok"] if isinstance(value, dict) else bool(value)
                detail = value.get("detail", "") if isinstance(value, dict) else ""
                print(f"    - {name}: {'ok' if ok else 'FAIL'}{f' ({detail})' if detail else ''}")
            if not report["pass"]:
                for name, value in report["checks"].items():
                    tail = value.get("stdout_tail") if isinstance(value, dict) else None
                    if tail and value.get("ok") is False:
                        print(f"      [{name}] đầu ra cuối:\n{tail}")
        print(f"\n=> {passed}/{len(reports)} target khai thác được ở mức app")

    return 0 if passed == len(reports) else 1


if __name__ == "__main__":
    sys.exit(main())
