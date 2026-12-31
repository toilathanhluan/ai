#!/usr/bin/env python3
"""Test toàn bộ đường ống verify_labs.py mà KHÔNG cần Docker.

Chạy:  python scripts/test_harness_offline.py

Vì sao cần: sau khi sửa harness (encoding, healthcheck, resolve container) thì
phải chứng minh chuỗi "dọn lab cũ -> up -> chờ cổng -> chạy PoC -> verify -> PASS"
vẫn đúng, nếu không thì lần chạy Docker kế tiếp lại là lần thử đầu tiên của code mới.

## Bài học v9.1 (đọc trước khi sửa file này)

Bản v9 dựng một file tên ``docker`` (không có đuôi) rồi nhét vào ``PATH``.
Trên Windows điều đó KHÔNG BAO GIỜ chạy: ``shutil.which`` và ``CreateProcess``
chỉ tìm theo ``PATHEXT`` (``.EXE/.CMD/.BAT``...), nên file không đuôi bị bỏ qua
và harness rơi xuống **docker.exe thật**.  Hệ quả tệ hơn "test fail": nó PASS.

Trên máy bạn, ``docker ps`` còn 12 container sót, trong đó
``cve_2026_0000_mock_p1-target-1`` vẫn ``Up (healthy)``.  Test chạy docker thật,
``compose up`` dùng lại container cũ, PoC thật ghi nonce thật -> "PASS" ở CẢ HAI
kịch bản, kể cả kịch bản "container exited".  Một self-test không thể fail thì
tệ hơn không có self-test.

Nên từ v9.1 file này làm 3 việc khác hẳn:

1. Không dựa vào PATH: đặt ``DOCKER_BIN`` (agents/lab.py đã đọc biến này) trỏ
   thẳng vào launcher, và launcher là ``.cmd`` trên Windows / shell script trên
   POSIX.  Không còn đường nào rơi xuống docker thật.
2. **Canary bắt buộc**: gọi ``docker __canary__`` trước khi chạy bất cứ thứ gì.
   Chỉ stub mới trả ``STUB-OK``.  Canary sai thì test DỪNG NGAY (không chạy
   kịch bản nào), vì chạy tiếp là chạm docker thật / container thật của bạn.
3. **Canary mức output**: kịch bản "lab khoẻ" phải in ra dấu ``[fake poc]`` —
   chuỗi chỉ stub mới sinh.  Có ``[fake poc]`` = PoC thật không hề chạy.

Stub KHÔNG mô phỏng sản phẩm nào; nó chỉ trả lời đúng những gì ``agents/lab.py``
và ``verify.py`` hỏi, để test phần *plumbing*: đọc UTF-8, parse
``compose ps --format json``, quyết định "container khoẻ", resolve container theo
label, dọn container cũ trước khi lên lab, lấy nonce từ PoC, so nonce trong proof.

Giới hạn phải nói rõ: PASS ở đây chứng minh harness + verify + PoC wiring chạy
đúng.  Nó KHÔNG chứng minh lab exploit được — việc đó cần Docker thật và
``scripts/verify_labs.py``.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

STUB = r'''#!/usr/bin/env python3
"""docker giả cho test plumbing — không pull, không build, không mạng.

Trạng thái lab nằm ở ``$FAKE_DOCKER_STATE/created`` để stub này còn mô phỏng
được đúng ca làm bạn mất một buổi: container SÓT từ lần chạy trước.
"""
import json
import os
import sys

STATE = os.environ["FAKE_DOCKER_STATE"]
MODE = os.environ.get("FAKE_DOCKER_MODE", "ok")
LOG = os.environ.get("FAKE_DOCKER_LOG", "")
CREATED = os.path.join(STATE, "created")


def log(argv):
    if LOG:
        with open(LOG, "a", encoding="utf-8") as fh:
            fh.write(" ".join(argv) + "\n")


def is_up():
    return os.path.exists(CREATED)


def up():
    with open(CREATED, "w", encoding="utf-8") as fh:
        fh.write("1")


def down():
    try:
        os.remove(CREATED)
    except OSError:
        pass


def read_nonce():
    try:
        return open(os.path.join(STATE, "nonce")).read().strip()
    except OSError:
        return ""


def save_nonce(value):
    with open(os.path.join(STATE, "nonce"), "w") as fh:
        fh.write(value)


def state_name():
    # "exited" = lab chết ngay khi boot; "stale" = container sót, đang khoẻ.
    return "exited" if MODE == "exited" else "running"


def main(argv):
    if not argv:
        return 1
    log(argv)
    cmd, args = argv[0], list(argv[1:])

    # canary: chỉ stub mới trả lời được câu này
    if cmd == "__canary__":
        print("STUB-OK " + MODE)
        return 0

    if cmd == "version":
        if "--format" in args:
            fmt = args[args.index("--format") + 1]
            print("amd64" if "Arch" in fmt else "27.0.0")
        else:
            print("Client: fake\nServer: fake")
        return 0

    if cmd == "image":
        return 0
    if cmd == "build":
        print("[fake] build ok")
        return 0
    if cmd == "cp":
        return 0

    if cmd == "inspect":
        name = args[-1] if args else ""
        alive = is_up() and state_name() == "running" and name
        print("true" if alive else "false")
        return 0

    if cmd == "ps":                   # --filter label=...project=P [service=S]
        project = service = ""
        for flag in args:
            if flag.startswith("label=com.docker.compose.project="):
                project = flag.split("=", 2)[-1]
            if flag.startswith("label=com.docker.compose.service="):
                service = flag.split("=", 2)[-1]
        if is_up() and project:
            # project-only = "liệt kê mọi container của project" (dùng khi dọn
            # container sót); project+service = resolve 1 container.
            for svc in ([service] if service else ["target", "attacker"]):
                print(f"{project}-{svc}-1")
        return 0

    if cmd == "exec":
        rest = [a for a in args if a not in ("-t", "-i")]
        while rest and rest[0] in ("-w", "--workdir"):
            rest = rest[2:]
        if not rest:
            return 1
        _name, rest = rest[0], rest[1:]
        if rest and rest[0] in ("bash", "sh"):
            rest = rest[1:]
        if rest and rest[0] in ("-c", "-lc"):
            rest = rest[1:]
        command = " ".join(rest)

        if not is_up():
            print("no such container", file=sys.stderr)
            return 1
        if state_name() == "exited" and "command -v bash" not in command:
            print("container is not running", file=sys.stderr)
            return 1
        if "command -v bash" in command:
            print("bash")
            return 0
        if "echo ok" in command:
            print("ok")
            return 0
        if "connect_ex" in command:
            print("rc=0")
            return 0
        if "curl " in command:
            print("200")
            return 0
        if "/dev/tcp/" in command:
            print("TCP_OK")
            return 0
        if "exploit.py" in command:
            tokens = command.split()
            if "--nonce" in tokens:
                save_nonce(tokens[tokens.index("--nonce") + 1])
            print("[fake poc] nonce written into target")
            return 0
        if "cat /tmp/proof.txt" in command:
            nonce = read_nonce()
            if nonce:
                print(nonce)
                return 0
            return 1
        if "verify_token.txt" in command:
            print("FLAG{fake}")
            return 0
        if "rm -f /tmp/proof.txt" in command or "rm -f " in command:
            return 0
        if "mkdir -p" in command or "printf" in command:
            return 0
        if "prepare_nonce" in command:
            return 0
        return 0

    if cmd == "compose":
        project = ""
        for i, a in enumerate(args):
            if a == "-p" and i + 1 < len(args):
                project = args[i + 1]
        words = [a for a in args if not a.startswith("-")]

        if "up" in words:
            up()
            print(f" Container {project}-target-1  Started")
            return 0
        if "down" in words:
            down()
            return 0
        if "ps" in words:
            if not is_up():
                return 0                      # không có container -> không in gì
            if "--format" in args and "json" in args:
                for service in ("target", "attacker"):
                    print(json.dumps({
                        "Name": f"{project}-{service}-1",
                        "Service": service,
                        "State": state_name(),
                        "Health": "",
                    }))
            else:
                for service in ("target", "attacker"):
                    print(f"{project}-{service}-1\t{state_name()}")
            return 0
        if "logs" in words:
            print(f"[fake] logs: {project}-target-1 exited with code 1 "
                  f"(telnetd: unknown option -- p)")
            return 0
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
'''


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass


def make_launcher(bindir: Path) -> Path:
    """Launcher chạy được trên MỌI hệ, không phụ thuộc PATHEXT.

    Windows: ``docker.cmd`` gọi thẳng python hiện tại (``.cmd`` nằm trong
    PATHEXT, còn file không đuôi thì không — đó chính là bug của v9).
    POSIX: shell script có shebang + bit +x.
    """
    stub_py = bindir / "docker_stub.py"
    stub_py.write_text(STUB, encoding="utf-8")

    if os.name == "nt":
        launcher = bindir / "docker.cmd"
        launcher.write_text(
            "@echo off\r\n"
            f'"{sys.executable}" "%~dp0docker_stub.py" %*\r\n',
            encoding="utf-8",
        )
        return launcher

    launcher = bindir / "docker"
    launcher.write_text(
        "#!/bin/sh\n"
        f'exec "{sys.executable}" "$(dirname "$0")/docker_stub.py" "$@"\n',
        encoding="utf-8",
    )
    launcher.chmod(launcher.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return launcher


def env_for(launcher: Path, state: Path, log: Path, mode: str) -> dict:
    env = dict(os.environ)
    # đi thẳng vào launcher: không có đường nào rơi xuống docker thật
    env["DOCKER_BIN"] = str(launcher)
    env["PATH"] = f"{launcher.parent}{os.pathsep}{env.get('PATH', '')}"
    env["FAKE_DOCKER_STATE"] = str(state)
    env["FAKE_DOCKER_LOG"] = str(log)
    env["FAKE_DOCKER_MODE"] = mode
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return env


def run_scenario(launcher: Path, tmp: Path, scenario: str, mode: str,
                 precreate: bool) -> tuple[bool, str]:
    state = tmp / f"state_{mode}"
    state.mkdir(exist_ok=True)
    if precreate:
        (state / "created").write_text("1", encoding="utf-8")
    log = state / "calls.log"
    if log.exists():
        log.unlink()

    env = env_for(launcher, state, log, mode)
    cmd = [sys.executable, "scripts/verify_labs.py",
           "--only", "CVE-2026-0000-mock", "--logs", "5", "--timeout", "20"]
    print(f"\n### kịch bản: {scenario}")
    print(f"$ {' '.join(cmd)}   (docker = stub, mode={mode}, leftover={precreate})")
    proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=600)
    out = (proc.stdout or "") + (proc.stderr or "")
    print(out)

    calls = log.read_text(encoding="utf-8") if log.exists() else ""
    if not calls.strip():
        print("  -> FAIL: stub không được gọi lần nào (DOCKER_BIN không có tác dụng)")
        return False, out
    if "compose" not in calls:
        print("  -> FAIL: stub không nhận được lệnh compose nào")
        return False, out
    return True, out


def check_ok(out: str) -> tuple[bool, str]:
    if "1/1 lab PASS" not in out:
        return False, "mong '1/1 lab PASS'"
    if "[fake poc]" not in out:
        return False, ("thiếu dấu '[fake poc]' -> PoC THẬT đã chạy, "
                       "nghĩa là stub không chặn được docker thật")
    if "docker server arch" not in out:
        return False, "thiếu dòng arch (verify_labs không chạy?)"
    return True, ""


def check_exited(out: str) -> tuple[bool, str]:
    wanted = ["container không running", "---- vì sao", "exited with code 1"]
    missing = [w for w in wanted if w not in out]
    if missing:
        return False, f"thiếu: {missing}"
    if "0/1 lab PASS" not in out:
        return False, "container exited mà vẫn báo PASS"
    return True, ""


def check_stale(out: str) -> tuple[bool, str]:
    """Container sót (đang khoẻ) phải bị dọn trước khi lab lên."""
    if "dọn" not in out:
        return False, ("không thấy bước dọn container cũ -> harness dùng lại "
                       "container của lần chạy trước (đúng cái làm PASS giả trên Windows)")
    if "1/1 lab PASS" not in out:
        return False, "sau khi dọn phải up lại và PASS"
    if "[fake poc]" not in out:
        return False, "PoC thật đã chạy -> stub không chặn được"
    return True, ""


def run_packaging_scenario(launcher: Path, tmp: Path) -> tuple[bool, str]:
    """v9.3 — gói thiếu file compose cần (v9.2: ./iris.env bị lọc khi nén).

    Dựng một "gói" tí hon (agents/ + verify.py + verify_labs.py + 1 target) trong
    thư mục tạm rồi chạy verify_labs trên ĐÚNG gói đó, với docker = stub.
    Mục đích: chứng minh guard nằm ĐÚNG đường chạy thật, không chỉ là hàm chết
    (đúng bài học v9: self-test PASS mà kịch bản exited chưa từng được chạy).
    """
    root = tmp / "pkgroot"
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    (root / "targets").mkdir(exist_ok=True)
    shutil.copy(ROOT / "scripts" / "verify_labs.py", root / "scripts" / "verify_labs.py")
    shutil.copy(ROOT / "verify.py", root / "verify.py")
    if not (root / "agents").exists():
        shutil.copytree(ROOT / "agents", root / "agents",
                        ignore=shutil.ignore_patterns("__pycache__"))

    t = root / "targets" / "CVE-TEST-pack"
    t.mkdir(exist_ok=True)
    (t / "target.json").write_text(json.dumps({
        "cve_id": "CVE-TEST-pack",
        "service": "http",
        "port": 8080,
        "target_url": "http://target:8080",
        "target_service": "target",
        "attacker_service": "attacker",
        "compose_file": "docker-compose.yml",
        "verify": {"type": "file", "path": "/tmp/proof.txt"},
    }), encoding="utf-8")
    (t / "docker-compose.yml").write_text(
        "services:\n"
        "  target:\n"
        "    image: cve-attacker:v9\n"
        "    env_file:\n"
        "      - ./lab.env\n",   # file này CỐ Ý không tạo
        encoding="utf-8",
    )

    state = tmp / "state_pack"
    state.mkdir(exist_ok=True)
    log = state / "calls.log"
    if log.exists():
        log.unlink()
    env = env_for(launcher, state, log, "ok")

    cmd = [sys.executable, "scripts/verify_labs.py",
           "--only", "CVE-TEST-pack", "--logs", "0", "--timeout", "20"]
    print("\n### kịch bản: gói thiếu file compose cần (env_file bị lọc)")
    print(f"$ {' '.join(cmd)}   (chạy trên gói tạm, docker = stub)")
    proc = subprocess.run(cmd, cwd=str(root), env=env, capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=600)
    out = (proc.stdout or "") + (proc.stderr or "")
    print(out)

    wanted = ["gói thiếu file compose cần", "lab.env",
              "lỗi đóng gói", "lab unavailable"]
    missing = [w for w in wanted if w not in out]
    if missing:
        return False, f"thiếu {missing} — guard không nằm trên đường chạy thật"
    if "0/1 lab PASS" not in out:
        return False, "phải là FAIL (gói thiếu file), không được PASS"
    calls = log.read_text(encoding="utf-8") if log.exists() else ""
    if " up " in f" {calls} " or " up\n" in calls:
        return False, "vẫn gọi compose up dù gói thiếu file -> tốn thời gian vô ích"
    return True, ""


def main() -> int:
    _utf8_stdio()
    print("=== HARNESS PLUMBING TEST (không cần Docker, không chạm Docker thật) ===")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        bindir = tmp / "bin"
        bindir.mkdir()
        launcher = make_launcher(bindir)

        # ---- canary: chứng minh stub thật sự được gọi, trước khi chạy gì khác
        state0 = tmp / "state_canary"
        state0.mkdir()
        canary_env = env_for(launcher, state0, state0 / "calls.log", "ok")
        try:
            canary = subprocess.run([str(launcher), "__canary__"], env=canary_env,
                                    capture_output=True, text=True, encoding="utf-8",
                                    errors="replace", timeout=60)
            canary_out = ((canary.stdout or "") + (canary.stderr or "")).strip()
        except Exception as exc:  # noqa: BLE001
            canary_out = f"{type(exc).__name__}: {exc}"
        if "STUB-OK" not in canary_out:
            print(f"\n[!] CANARY THẤT BẠI: launcher không chạy được stub ({canary_out!r})")
            print("[!] Dừng tại đây — chạy tiếp là chạm docker/container thật của bạn.")
            print("\nHARNESS PLUMBING TEST FAILED ['canary']")
            return 1
        print(f"[i] canary: stub trả lời đúng ({canary_out})")
        print(f"[i] real docker trên PATH: {shutil.which('docker') or '(không có)'} "
              f"— test này KHÔNG dùng tới nó")

        failures: list[str] = []
        scenarios = [
            ("lab khoẻ", "ok", False, check_ok),
            ("container exited", "exited", False, check_exited),
            ("container cũ còn sót (đang khoẻ)", "stale", True, check_stale),
        ]
        ok_pack, why_pack = run_packaging_scenario(launcher, tmp)
        if ok_pack:
            print("  -> PASS")
        else:
            print(f"  -> FAIL: {why_pack}")
            failures.append("gói thiếu file compose cần")
        for scenario, mode, precreate, checker in scenarios:
            stub_ok, out = run_scenario(launcher, tmp, scenario, mode, precreate)
            if not stub_ok:
                failures.append(scenario)
                continue
            ok, why = checker(out)
            if ok:
                print("  -> PASS")
            else:
                print(f"  -> FAIL: {why}")
                failures.append(scenario)

        print()
        print("HARNESS PLUMBING TEST",
              "PASSED" if not failures else f"FAILED {failures}")
        return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
