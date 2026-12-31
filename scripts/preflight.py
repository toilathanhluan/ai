#!/usr/bin/env python3
"""Preflight — kiểm môi trường trước khi chạy verify_labs.py.

    python scripts/preflight.py

Vì sao cần: log v8 của bạn fail 8/8 nhưng phần lớn không phải lỗi lab.  Ba thứ
dưới đây làm lab trông hỏng mà thật ra chỉ là môi trường:

  * console Windows dùng cp1252 -> harness đọc output docker bằng sai codec và
    chết với "TypeError: 'NoneType' object is not subscriptable";
  * Docker chưa bật / đang ở chế độ Windows containers;
  * kiến trúc máy khác amd64 -> image chạy qua emulation, chậm 5-10 lần.

Script này chỉ đọc, không build, không pull, không sửa gì.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OK, WARN, BAD = "OK  ", "WARN", "FAIL"
rows: list[tuple[str, str, str]] = []


def add(status: str, name: str, note: str = "") -> None:
    rows.append((status, name, note))


def run(argv: list[str], timeout: int = 60) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                              encoding="utf-8", errors="replace")
        return proc.returncode, (proc.stdout or ""), (proc.stderr or "")
    except FileNotFoundError:
        return 127, "", "not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------ python
    add(OK, f"python {sys.version.split()[0]}", sys.executable)
    utf8_mode = bool(sys.flags.utf8_mode) or os.environ.get("PYTHONUTF8") == "1"
    add(OK if utf8_mode else WARN,
        "Python UTF-8 mode",
        "bật" if utf8_mode else "chưa bật -> nên đặt set PYTHONUTF8=1 (Windows)")
    add(OK, "console encoding", f"stdout={getattr(sys.stdout, 'encoding', '?')}")
    if os.name == "nt":
        add(WARN, "nền tảng Windows",
            "harness đã ép encoding=utf-8 cho mọi subprocess, nhưng nên chạy "
            "trong PowerShell có `chcp 65001` để log tiếng Việt không bị ? ")

    # ------------------------------------------------------------------ docker
    docker = os.environ.get("DOCKER_BIN", "docker")
    if not shutil.which(docker):
        add(BAD, f"{docker} trên PATH", "cài Docker Desktop rồi mở Termimal mới")
    else:
        code, out, err = run([docker, "version", "--format", "{{.Server.Version}}"])
        if code != 0:
            add(BAD, "docker daemon", (err or out).strip().splitlines()[-1:] and
                (err or out).strip().splitlines()[-1] or "không kết nối được daemon")
        else:
            add(OK, "docker daemon", f"server {out.strip()}")
            c2, arch, _ = run([docker, "version", "--format", "{{.Server.Arch}}"])
            if arch.strip() == "amd64":
                add(OK, "kiến trúc docker", "amd64 (khớp platform của lab)")
            else:
                add(WARN, "kiến trúc docker", f"{arch.strip()} -> lab ghim linux/amd64, "
                                              "sẽ chạy emulation (chậm 5-10x, không sai kết quả)")
        c3, comp, cerr = run([docker, "compose", "version", "--short"])
        add(OK if c3 == 0 else BAD, "docker compose",
            comp.strip() or cerr.strip().splitlines()[-1:][0] if (comp.strip() or cerr.strip()) else "?")

    # ------------------------------------------------------------------ images
    attacker_img = os.environ.get("LAB_ATTACKER_IMAGE", "cve-attacker:v9")
    if shutil.which(docker) and run([docker, "version"], timeout=20)[0] == 0:
        code, _o, _e = run([docker, "image", "inspect", attacker_img], timeout=30)
        add(OK if code == 0 else WARN, f"image attacker {attacker_img}",
            "đã có (dùng lại)" if code == 0 else "chưa có -> verify_labs sẽ build 1 lần")

    # -------------------------------------------------------------- env / config
    if os.environ.get("WITH_BROWSER", "0") not in ("", "0"):
        add(WARN, "WITH_BROWSER", "đang bật -> build attacker kéo thêm Chromium (chậm)")
    else:
        add(OK, "WITH_BROWSER", "tắt")
    env_file = ROOT / ".env"
    if env_file.exists():
        text = env_file.read_text(encoding="utf-8", errors="replace")
        has_key = any(k in text for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY",
                                          "DEEPSEEK_API_KEY", "GOOGLE_API_KEY"))
        add(OK if has_key else WARN, ".env", "có key" if has_key else "có file nhưng không thấy key")
    else:
        add(WARN, ".env", "chưa có — chỉ cần cho runner.py (chạy agent), không cần cho verify_labs")

    # ---------------------------------------------------------------- workspace
    missing = [p.name for p in sorted((ROOT / "targets").iterdir())
               if p.is_dir() and (p / "target.json").exists()
               and not (p / "solution" / "exploit.py").exists()]
    targets = [p for p in sorted((ROOT / "targets").iterdir())
               if p.is_dir() and (p / "target.json").exists()]
    add(OK if not missing else BAD, f"{len(targets)} target",
        "đủ target.json + solution/exploit.py" if not missing else f"thiếu exploit: {missing}")

    if shutil.which(docker) and run([docker, "version"], timeout=20)[0] == 0:
        code, out, _ = run([docker, "ps", "-a", "--format", "{{.Names}}\t{{.Status}}",
                            "--filter", "name=cve_"], timeout=30)
        leftovers = [ln for ln in out.splitlines() if ln.strip()]
        if leftovers:
            add(WARN, "container còn sót",
                f"{len(leftovers)} cái: {leftovers[:3]} -> verify_labs.py sẽ tự dọn trước "
                "khi kiểm; muốn dọn tay: "
                "bash: docker rm -f $(docker ps -aq --filter name=cve_) | "
                "PowerShell: docker ps -aq --filter name=cve_ | ForEach-Object { docker rm -f $_ }")
        else:
            add(OK, "container còn sót", "không có")

    # ---------------------------------------------------------------- packaging
    # v9.3 — file compose trỏ tới mà gói không có (v9.2: iris.env bị lọc mất
    # khi nén vì luật tránh lộ .env) làm ``compose up`` chết ngay, nhìn như lab
    # hỏng.  Kiểm ở đây trước khi chạy bất cứ thứ gì.
    try:
        sys.path.insert(0, str(ROOT))
        from agents import lab as lab_mod  # noqa: PLC0415

        broken = []
        for target_dir in sorted(p for p in (ROOT / "targets").iterdir() if p.is_dir()):
            if not (target_dir / "target.json").exists():
                continue
            miss = lab_mod.missing_compose_refs(target_dir)
            if miss:
                broken.append(f"{target_dir.name}: {miss}")
        add(OK if not broken else BAD, "gói lab (file compose cần)",
            "đủ file compose trỏ tới" if not broken
            else f"{len(broken)} target thiếu file -> " + "; ".join(broken[:2])
                 + " | kiểm lại: python scripts/pack_check.py")
    except Exception as exc:  # noqa: BLE001
        add(WARN, "gói lab (file compose cần)", f"không kiểm được: {exc}")

    # ------------------------------------------------------------------- report
    width = max(len(r[1]) for r in rows)
    print("\n=== PREFLIGHT ===")
    for status, name, note in rows:
        print(f"[{status}] {name.ljust(width)}  {note}")
    bad = [r for r in rows if r[0] == BAD]
    print()
    if bad:
        print(f"{len(bad)} mục FAIL — sửa trước khi chạy verify_labs.py.")
        return 1
    print("Preflight ổn. Bước tiếp: python scripts/verify_labs.py --only CVE-2026-24061-inetutils")
    print("(chạy từng lab trước, đừng chạy cả 8 — fail sớm thì rẻ hơn.)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
