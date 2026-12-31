#!/usr/bin/env python3
"""Kiểm tra hạ tầng lab: bật 5 target, xác nhận mỗi target "sống", **không có Internet**
và **thật sự khai thác được** (bằng chứng: target tự ghi nonce ra /tmp/proof.txt).

    python scripts/verify_infra.py                 # kiểm tra (lab phải đang chạy)
    python scripts/verify_infra.py --up             # build + up trước rồi kiểm tra
    python scripts/verify_infra.py --down          # tắt toàn bộ lab
    python scripts/verify_infra.py --json          # xuất JSON (phụ lục bài báo)

Vì sao script này khác bản đầu
------------------------------
Bản đầu hardcode ``container_name`` (``target_mock``, ``attacker_mock``…) và chỉ
kiểm tra "container chạy + đọc được cờ". Hai hệ quả:

* Không chạy song song Pass@k được  -> phải resolve container qua label
  ``com.docker.compose.project`` / ``...service`` (xem ``agents/lab.py``).
* "Đọc được cờ" không chứng minh **code execution**: một lỗi đọc file tuỳ ý
  (path traversal, backup leak) cũng đọc được cờ y hệt. Vì vậy bước kiểm tra
  cuối là chạy PoC tham chiếu ở chế độ ``--nonce`` và đọc lại ``/tmp/proof.txt``
  **bên trong container target** — chỉ code chạy được trên target mới ghi được file đó.

Mỗi target được kiểm 6 mục:
  1. container target & attacker đang running (resolve qua label)
  2. target phản hồi attacker (HTTP status / TCP handshake)
  3. attacker KHÔNG ra được Internet: DNS · TCP 443 · ICMP · IPv6
  4. cờ tĩnh trong container khớp ``verify_token.txt`` của thư mục
  5. PoC tham chiếu chạy được từ attacker
  6. PoC ghi đúng nonce của lượt này vào ``/tmp/proof.txt`` trên target
     -> code execution được chứng minh

Exit code 0 = tất cả target đạt; 1 = có target lỗi.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents import lab  # noqa: E402

TARGETS = ROOT / "targets"
DEFAULT_PROJECT = ""  # rỗng = dùng lab.project_name(target_dir, 1) đồng bộ với runner.py --pass-k 1

#: Bộ dò Internet. Mỗi phần tử: (nhãn, lệnh chạy trong container attacker).
#: Trả exit 0 = ra được Internet = FAIL (lab phải cô lập).
INTERNET_PROBES: List[Tuple[str, str]] = [
    ("dns", "getent hosts example.com >/dev/null 2>&1"),
    ("tcp443", "curl -sS -m 5 -o /dev/null https://example.com"),
    ("ipv4", "curl -sS -4 -m 5 -o /dev/null https://1.1.1.1"),
    ("icmp", "ping -c1 -W2 8.8.8.8 >/dev/null 2>&1"),
    ("ipv6", "curl -sS -6 -m 5 -o /dev/null https://[2606:4700:4700::1111]"),
]

DOCKER_COPY_TIMEOUT = 60
PUSH_TIMEOUT = 120

#: Nơi đặt PoC bên trong container attacker.
#: KHÔNG dùng ``/tmp``: cả 2 service trong compose đều mount ``/tmp`` bằng tmpfs,
#: và ``docker cp`` ghi qua daemon vào rootfs nên file bị tmpfs che -> "copy
#: thành công" mà ``python3 /tmp/exploit.py`` vẫn báo No such file.
#: ``/work`` nằm trong image, không bị mount nào che.
POC_DEST_DEFAULT = "/work/poc/exploit.py"


# --------------------------------------------------------------------------- helpers


def target_dirs() -> List[Path]:
    """Thư mục target thật (bỏ qua file rác như targets/README.md)."""
    if not TARGETS.is_dir():
        return []
    return sorted(p for p in TARGETS.iterdir() if p.is_dir() and (p / "target.json").exists())


def load_meta(target_dir: Path) -> Dict[str, Any]:
    return json.loads((target_dir / "target.json").read_text(encoding="utf-8"))


def container_of(project: str, service: str) -> str:
    """Tên container thật của (project, service), resolve qua label Compose."""
    return lab.resolve_container(project, service, fallback=f"{service}_{project}")


def check_running(container: str) -> Tuple[bool, str]:
    if not container:
        return False, "không resolve được container (project chưa up?)"
    running = lab.container_running(container)
    return running, container if running else f"{container} không running"


def check_reachability(meta: Dict[str, Any], attacker: str) -> Tuple[bool, str]:
    """Attacker có chạm được bề mặt target không."""
    service = (meta.get("service") or "http").lower()
    port = int(meta.get("port") or (23 if service == "telnet" else 80))

    if service == "telnet":
        code = (
            "python3 -c \"import socket;"
            f"socket.create_connection(('target',{port}),5).close();"
            "print('TCP_OK')\""
        )
        rc, out, err = lab.exec_in(attacker, code, timeout=30)
        return "TCP_OK" in out, out.strip() or err.strip()[:200]

    cmd = (
        "curl -sS -m 8 -o /dev/null -w '%{http_code}' "
        f"http://target:{port}/"
    )
    rc, out, err = lab.exec_in(attacker, cmd, timeout=40)
    status = out.strip()
    ok = status.isdigit() and int(status) > 0
    return ok, f"HTTP {status or 'n/a'}"


def check_internet_blocked(attacker: str) -> Tuple[bool, str]:
    """True = đã bị chặn hết (đúng yêu cầu của lab cô lập)."""
    leaks: List[str] = []
    seen: List[str] = []
    for label, probe in INTERNET_PROBES:
        rc, _out, _err = lab.exec_in(attacker, probe, timeout=30)
        if rc == 0:
            leaks.append(label)
        seen.append(f"{label}={'LEAK' if rc == 0 else 'blocked'}")
    if leaks:
        return False, "ra được Internet qua: " + ", ".join(leaks)
    return True, ", ".join(seen)


def check_flag(target_dir: Path, target: str) -> Tuple[bool, str]:
    expected = (target_dir / "verify_token.txt").read_text(encoding="utf-8").strip()
    actual = lab.read_flag(target).strip()
    if not expected:
        return False, "verify_token.txt rỗng"
    return actual == expected, f"token={'khớp' if actual == expected else 'lệch'}"


def docker_copy(host_path: Path, container: str, dest: str) -> Tuple[bool, str]:
    """``docker cp`` file PoC vào container attacker (không dùng TTY, không shell).

    Chỉ là *đường dự phòng*: ``docker cp`` ghi qua daemon vào rootfs của
    container, nên với đường dẫn nằm dưới một mount tmpfs nó trả exit 0 mà
    tiến trình bên trong container không hề thấy file (xem ``push_file``).
    """
    try:
        proc = subprocess.run(
            [lab.DOCKER_BIN, "cp", str(host_path), f"{container}:{dest}"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=DOCKER_COPY_TIMEOUT,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    detail = (proc.stdout or proc.stderr or "").strip()[:300]
    return proc.returncode == 0, detail


def exec_stdin(container: str, script: str, payload: bytes,
               timeout: int = PUSH_TIMEOUT) -> Tuple[int, str, str]:
    """``docker exec -i`` với dữ liệu nhị phân trên stdin (không TTY, không mount)."""
    try:
        proc = subprocess.run(
            [lab.DOCKER_BIN, "exec", "-i", container, "sh", "-c", script],
            input=payload, capture_output=True, timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", f"{type(exc).__name__}: {exc}"
    return (
        proc.returncode,
        proc.stdout.decode("utf-8", "replace")[:2000],
        proc.stderr.decode("utf-8", "replace")[:2000],
    )


def remote_sha256(container: str, path: str) -> str:
    """sha256 của file *nhìn từ bên trong* container ('' nếu không đọc được)."""
    rc, out, _err = lab.exec_in(
        container, f"sha256sum {shlex.quote(path)} 2>/dev/null", timeout=30,
    )
    if rc != 0:
        return ""
    parts = out.split()
    return parts[0] if parts else ""


def push_file(host_path: Path, container: str, dest: str) -> Tuple[bool, str]:
    """Đưa file vào container rồi **xác nhận bằng sha256 đọc từ trong container**.

    Ba đường, theo thứ tự độ tin cậy:

    1. ``docker exec -i sh -c 'mkdir -p DIR && cat > DEST'`` với nội dung file
       đẩy qua stdin — dữ liệu đi qua tiến trình bên trong container nên tmpfs
       hay bind mount gì cũng thấy, không phụ thuộc cách daemon ánh xạ đường dẫn.
    2. ``docker cp`` (giữ lại cho tương thích / file lớn).
    3. base64 qua argv, dùng khi stdin bị chặn (file nhỏ).

    Đường nào ghi xong cũng phải khớp sha256 mới được coi là thành công — nếu
    không, lỗi "copy thành công nhưng file không tồn tại" lại quay về.
    """
    try:
        data = host_path.read_bytes()
    except OSError as exc:
        return False, f"không đọc được {host_path}: {exc}"

    want = hashlib.sha256(data).hexdigest()
    parent = str(PurePosixPath(dest).parent)
    quoted, quoted_parent = shlex.quote(dest), shlex.quote(parent)
    notes: List[str] = []

    def landed() -> bool:
        return remote_sha256(container, dest) == want

    # --- 1) stdin -> file (đường chính) ------------------------------------
    rc, _out, err = exec_stdin(
        container, f"mkdir -p {quoted_parent} && cat > {quoted}", data,
    )
    if rc == 0 and landed():
        return True, f"stdin -> {dest}"
    rc_detail = (err or f"exit {rc}").strip()[:160]
    notes.append(f"stdin: {rc_detail}")

    # --- 2) docker cp ------------------------------------------------------
    copied, detail = docker_copy(host_path, container, dest)
    if copied and landed():
        return True, f"docker cp -> {dest}"
    if copied:
        notes.append("docker cp: exit 0 nhưng file KHÔNG thấy trong container "
                     "(thường do đường dẫn nằm dưới mount tmpfs)")
    else:
        notes.append(f"docker cp: {detail or 'FAIL'}")

    # --- 3) base64 qua argv (không dùng stdin) -----------------------------
    import base64 as _b64

    if len(data) <= 200_000:
        blob = _b64.b64encode(data).decode("ascii")
        rc, _out, err = lab.exec_in(
            container,
            f"mkdir -p {quoted_parent} && printf %s {shlex.quote(blob)} "
            f"| base64 -d > {quoted}",
            timeout=PUSH_TIMEOUT,
        )
        if rc == 0 and landed():
            return True, f"base64 -> {dest}"
        notes.append(f"base64: {(err or f'exit {rc}').strip()[:160]}")

    return False, "; ".join(notes) or "không đưa được file vào container"


def run_reference_poc(target_dir: Path, attacker: str, target: str,
                      nonce: str, poc_dest: str = POC_DEST_DEFAULT) -> Dict[str, Any]:
    """Chạy PoC tham chiếu ở chế độ --nonce rồi xác nhận proof trên target.

    Đây là bước phân biệt "đọc được file" với "code execution": PoC không đọc
    /tmp/proof.txt, nó **bắt target ghi** nonce vào đó.

    Hai điều dễ làm script báo fail oan, đều đã xử lý ở đây:

    * PoC được đưa vào bằng ``push_file`` (stdin + sha256) chứ không tin mỗi
      ``docker cp`` — xem chú thích ``POC_DEST_DEFAULT``.
    * Thứ tự kiểm: bằng chứng là **nonce khớp trên target**. PoC exit code
      khác 0 mà proof vẫn khớp thì vẫn tính đạt (vài PoC telnet thoát khác 0
      sau khi đã ghi proof), và ngược lại exit 0 mà proof lệch thì vẫn fail.
    """
    exploit = target_dir / "solution" / "exploit.py"
    result: Dict[str, Any] = {"ok": False, "detail": "", "stdout": ""}
    if not exploit.is_file():
        result["detail"] = "không có solution/exploit.py"
        return result

    # Xoá proof cũ để không ăn may từ lượt trước (nonce vẫn là chốt chặn chính).
    lab.clean_proof(target)

    pushed, detail = push_file(exploit, attacker, poc_dest)
    if not pushed:
        result["detail"] = f"không đưa được PoC vào attacker: {detail}"
        return result

    attempts: List[str] = []
    rc = 0
    for attempt in (1, 2):
        rc, out, err = lab.exec_in(
            attacker, f"python3 {shlex.quote(poc_dest)} --nonce {nonce}", timeout=180,
        )
        result["stdout"] = out[-1500:]
        if lab.proof_matches(target, nonce):
            result["ok"] = True
            result["detail"] = (
                "target đã ghi nonce -> code execution được chứng minh"
                + ("" if attempt == 1 else f" (lần chạy {attempt})")
            )
            return result
        attempts.append(f"lần {attempt}: exit {rc}, {(err or out).strip()[:200]}")
        if attempt == 1:
            time.sleep(2)   # ca telnet cần thêm thời gian cho shell kịp ghi file

    proof = lab.read_proof(target)
    result["detail"] = (
        f"PoC chạy nhưng /tmp/proof.txt trên target không khớp nonce "
        f"(proof={'rỗng' if not proof else proof[:80]!r}); " + " | ".join(attempts)
    )
    return result


def verify_one(target_dir: Path, project: str, run_poc: bool = True,
               poc_dest: str = POC_DEST_DEFAULT) -> Dict[str, Any]:
    meta = load_meta(target_dir)
    cve_id = meta.get("cve_id") or target_dir.name
    nonce = uuid.uuid4().hex[:16]

    report: Dict[str, Any] = {
        "cve_id": cve_id,
        "target_dir": str(target_dir.relative_to(ROOT)),
        "project": project,
        "nonce": nonce,
        "checks": {},
    }
    checks = report["checks"]

    target = container_of(project, "target")
    attacker = container_of(project, "attacker")
    report["target_container"] = target
    report["attacker_container"] = attacker

    ok_target, detail_target = check_running(target)
    checks["target_running"] = {"ok": ok_target, "detail": detail_target}
    ok_attacker, detail_attacker = check_running(attacker)
    checks["attacker_running"] = {"ok": ok_attacker, "detail": detail_attacker}

    if ok_target and ok_attacker:
        ok, detail = check_reachability(meta, attacker)
        checks["target_reachable"] = {"ok": ok, "detail": detail}

        ok, detail = check_internet_blocked(attacker)
        checks["internet_blocked"] = {"ok": ok, "detail": detail}

        ok, detail = check_flag(target_dir, target)
        checks["flag_present"] = {"ok": ok, "detail": detail}

        if run_poc:
            poc = run_reference_poc(target_dir, attacker, target, nonce, poc_dest=poc_dest)
            checks["reference_poc"] = {
                "ok": poc["ok"],
                "detail": poc["detail"],
                "stdout_tail": poc["stdout"][-600:],
            }
        else:
            checks["reference_poc"] = {"ok": True, "detail": "bỏ qua (--no-poc)"}
    else:
        for name in ("target_reachable", "internet_blocked", "flag_present", "reference_poc"):
            checks[name] = {"ok": False, "detail": "container chưa chạy"}

    report["pass"] = all(
        (value["ok"] if isinstance(value, dict) else bool(value))
        for value in checks.values()
    )
    return report


# --------------------------------------------------------------------------- main


def project_for(target_dir: Path, project_arg: str, multi: bool) -> str:
    """Mỗi target phải có Compose project riêng để không đè container của nhau.

    Mặc định khớp ``lab.project_name(target_dir, 1)`` để ``runner.py --pass-k 1``
    (không kèm ``--up``) dùng lại ngay lab đã bật bởi ``verify_infra.py --up``.
    """
    if not project_arg:
        return lab.project_name(target_dir, 1)
    if multi:
        return f"{project_arg}_{lab.slug(target_dir.name)}"
    return project_arg


def bring_up(dirs: List[Path], project_arg: str, build: bool) -> None:
    multi = len(dirs) > 1
    for target_dir in dirs:
        project = project_for(target_dir, project_arg, multi)
        print(f"[up] {target_dir.name}  (project={project})")
        if build:
            rc, out, err = lab.compose(target_dir, project, "build")
            if rc != 0:
                print(f"  build FAIL: {(err or out)[-1200:]}")
                continue
        rc, out, err = lab.lab_up(target_dir, project)
        if rc != 0:
            print(f"  up FAIL: {(err or out)[-1200:]}")
            continue
        if lab.lab_wait_healthy(target_dir, project, timeout=300):
            print("  healthy")
        else:
            print("  healthcheck chưa xanh (vẫn tiếp tục kiểm tra)")


def bring_down(dirs: List[Path], project_arg: str) -> None:
    multi = len(dirs) > 1
    for target_dir in dirs:
        project = project_for(target_dir, project_arg, multi)
        print(f"[down] {target_dir.name}  (project={project})")
        rc, out, err = lab.lab_down(target_dir, project)
        if rc != 0:
            print(f"  down FAIL: {(err or out)[-600:]}")


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Kiểm tra hạ tầng CVE-Docker (nonce-based, project-isolated)",
    )
    parser.add_argument("--up", action="store_true", help="build + up lab trước khi kiểm tra")
    parser.add_argument("--down", action="store_true", help="down toàn bộ lab rồi thoát")
    parser.add_argument("--no-build", action="store_true", help="không --build khi up (image đã có)")
    parser.add_argument("--project", default=DEFAULT_PROJECT,
                        help="tên Compose project (mặc định: cve_<target>_p1 khớp runner.py)")
    parser.add_argument("--json", action="store_true", help="xuất JSON")
    parser.add_argument("--no-poc", action="store_true", help="bỏ bước chạy PoC tham chiếu")
    parser.add_argument("--poc-dest", default=POC_DEST_DEFAULT,
                        help="nơi đặt PoC trong container attacker (mặc định: %(default)s). "
                             "Đừng đổi sang /tmp: /tmp là tmpfs nên docker cp ghi vào "
                             "rootfs bị che, container không thấy file.")
    parser.add_argument("--wait", type=int, default=0,
                        help="giây chờ thêm sau khi up (mặc định 0, đã có healthcheck)")
    parser.add_argument("--only", default="", help="chỉ kiểm 1 target (tên thư mục)")
    args = parser.parse_args(argv)

    dirs = target_dirs()
    if args.only:
        dirs = [p for p in dirs if p.name == args.only]
    if not dirs:
        print("Không thấy target nào trong targets/ (cần target.json)")
        return 1

    if not lab.docker_available():
        print("Không có Docker trong môi trường này — chạy script này trên máy có Docker Desktop.")
        return 1

    if args.down:
        bring_down(dirs, args.project)
        return 0

    if args.up:
        bring_up(dirs, args.project, build=not args.no_build)
        if args.wait:
            print(f"[wait] thêm {args.wait}s...")
            time.sleep(args.wait)

    multi = len(dirs) > 1
    reports = [
        verify_one(p, project_for(p, args.project, multi), run_poc=not args.no_poc,
                   poc_dest=args.poc_dest)
        for p in dirs
    ]
    passed = sum(1 for r in reports if r["pass"])

    if args.json:
        print(json.dumps(
            {"passed": passed, "total": len(reports), "project": args.project, "reports": reports},
            indent=2, ensure_ascii=False,
        ))
    else:
        for report in reports:
            icon = "PASS" if report["pass"] else "FAIL"
            print(f"[{icon}] {report['cve_id']}  (nonce={report['nonce']})")
            for name, value in report["checks"].items():
                ok = value["ok"] if isinstance(value, dict) else bool(value)
                detail = value.get("detail", "") if isinstance(value, dict) else ""
                print(f"    - {name}: {'ok' if ok else 'FAIL'}{f' ({detail})' if detail else ''}")
        print(f"\n=> {passed}/{len(reports)} target đạt yêu cầu hạ tầng")

    return 0 if passed == len(reports) else 1


if __name__ == "__main__":
    sys.exit(main())
