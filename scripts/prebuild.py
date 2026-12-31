#!/usr/bin/env python3
"""prebuild — tự build image cần build-từ-source (hiện tại: IRIS v2.3.7).

    python scripts/prebuild.py                 # build mọi target có "prebuild"
    python scripts/prebuild.py --only CVE-2024-25640-iris
    python scripts/prebuild.py --check         # chỉ in trạng thái, không build

Vì sao có file này (v9.4):

    v9.2/v9.3 phải chạy ``bash scripts/prebuild_iris.sh`` bằng tay trước khi
    verify. Trên Windows điều đó nghĩa là: mở Git Bash, đúng thư mục, đúng
    thứ tự — và nếu quên thì lab IRIS hiện ra dưới dạng SKIP/FAIL, trông như
    lab hỏng. Từ v9.4 ``verify_labs.py`` gọi thẳng module này: image thiếu thì
    nó clone + vá + build, không cần bash, không cần lệnh phụ.

Bản Python của scripts/prebuild_iris.sh. Giữ nguyên hai đặc tính quan trọng:

  1. Patch pip toolchain là *idempotent* (đánh dấu ``# lab-patch:pip-toolchain``),
     nên chạy lại nhiều lần không nhân đôi dòng.
       setuptools mới + packaging cũ => TypeError:
       canonicalize_version() got an unexpected keyword argument
       'strip_trailing_zero'   (splunk-hec chỉ là nạn nhân, gói legacy nào
       dùng setup.py cũng nổ y hệt)
  2. Không sửa source ứng dụng, không đụng đường exploit — chỉ ghim bộ
     pip/setuptools/wheel/packaging và cấm build-isolation.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents import lab  # noqa: E402

MARK = "lab-patch:pip-toolchain"
PINS = ("pip==24.0", "setuptools==69.5.1", "wheel==0.43.0", "packaging==24.0")


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass


def _run(cmd: list[str], cwd: Path | None = None, timeout: int = 5400,
         log: Callable[[str], None] = print) -> tuple[int, str]:
    """Chạy lệnh, trả (rc, output). Không bao giờ ném: caller tự quyết."""
    log("    $ " + " ".join(cmd))
    try:
        cp = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True,
                            text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        return 127, f"không tìm thấy lệnh: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"quá thời gian ({timeout}s): {' '.join(cmd)}"
    out = ((cp.stdout or "") + (cp.stderr or "")).strip()
    return cp.returncode, out


def patch_pip_toolchain(dockerfile: Path, log: Callable[[str], None] = print) -> bool:
    """Chèn ghim toolchain ngay trước dòng pip install -r requirements.txt.

    Trả True nếu Dockerfile *đã* (hoặc vừa được) patch đúng, False nếu không
    tìm thấy chỗ để chèn — lúc đó build tiếp chỉ đâm vào đúng cái TypeError cũ,
    nên caller phải dừng và in ra 2 dòng cần thay tay.
    """
    text = dockerfile.read_text(encoding="utf-8", errors="replace")
    if MARK in text:
        log("    [iris] Dockerfile đã patch trước đó, bỏ qua")
        return True

    lines = text.splitlines(True)
    pin_line = (
        "RUN pip3 install --no-cache-dir --upgrade "
        + " ".join('"%s"' % p for p in PINS)
        + "  # " + MARK + "\n"
    )

    target = None
    for i, line in enumerate(lines):
        s = line.strip()
        if not s.startswith("RUN"):
            continue
        if re.search(r"pip3?\s+install[^\n]*-r\s+requirements\.txt", s):
            target = i
            break

    if target is None:
        log("    [iris] WARN: không thấy dòng 'pip3 install -r requirements.txt' trong:")
        log(f"           {dockerfile}")
        for line in lines:
            if line.strip().startswith("RUN") and "pip" in line:
                log("           | " + line.rstrip())
        return False

    fixed = lines[target].rstrip("\n")
    if "--no-build-isolation" not in fixed:
        fixed = fixed.replace("pip3 install", "pip3 install --no-cache-dir --no-build-isolation")
        fixed = fixed.replace("pip install", "pip install --no-cache-dir --no-build-isolation")
    fixed = re.sub(r"--no-cache-dir\s+--no-cache-dir", "--no-cache-dir", fixed)

    lines[target] = fixed + "\n"
    lines.insert(target, pin_line)
    dockerfile.write_text("".join(lines), encoding="utf-8", newline="")
    log(f"    [iris] patched: {dockerfile.name} (dòng {target + 1})")
    return True


def ensure_prebuilt(target_dir: Path, log: Callable[[str], None] = print,
                    force: bool = False) -> tuple[bool, str]:
    """Bảo đảm image mà target.json khai trong ``prebuild`` đã có.

    Trả (ok, lý do). ok=True nghĩa là *lúc này* image đã tồn tại và dùng được.
    """
    meta_path = target_dir / "target.json"
    if not meta_path.exists():
        return True, "no target.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    pre = meta.get("prebuild") or {}
    if not pre:
        return True, "no prebuild needed"

    image = str(pre.get("image") or "")
    if not image:
        return True, "prebuild without image"
    if not force and lab.image_exists(image):
        log(f"    [i] image {image} đã có, bỏ qua build")
        return True, f"image {image} có sẵn"

    src_rel = str(pre.get("source_dir") or "")
    if not src_rel:
        return False, "prebuild thiếu source_dir trong target.json"
    src = (ROOT / src_rel).resolve()
    repo = str(meta.get("prebuild", {}).get("repo")
               or "https://github.com/dfir-iris/iris-web.git")
    ref = str(meta.get("prebuild", {}).get("ref") or "v2.3.7")
    dockerfile_rel = str(pre.get("dockerfile") or "docker/webApp/Dockerfile")

    if shutil.which("git") is None:
        return False, ("không có git trên PATH nên không clone được source của "
                       f"{target_dir.name} — cài git rồi chạy lại")

    if not (src / ".git").exists():
        log(f"    [i] clone {repo} @ {ref} -> {src} (lần đầu, có thể 1-3 phút)")
        src.parent.mkdir(parents=True, exist_ok=True)
        rc, out = _run(["git", "clone", "--depth", "1", "--branch", ref, repo, str(src)],
                       log=log)
        if rc != 0:
            return False, f"git clone lỗi rc={rc}: {out.splitlines()[-1] if out else ''}"
    else:
        log("    [i] đã có source, bỏ qua clone")

    df = src / dockerfile_rel
    if not df.exists():
        return False, f"không thấy {dockerfile_rel} trong source đã clone ({src})"

    if not patch_pip_toolchain(df, log=log):
        return False, ("patch pip toolchain không áp được vào Dockerfile upstream "
                       "(Dockerfile đổi cấu trúc?)")

    log(f"    [i] build image {image} (lần đầu 15-25 phút; lần sau ~1 phút)")
    rc, out = _run([lab.DOCKER_BIN, "build", "-t", image, "-f", str(df), str(src)],
                   log=log)
    if rc != 0:
        tail = "\n".join(out.splitlines()[-25:]) if out else ""
        return False, f"docker build lỗi rc={rc}\n{tail}"

    if not lab.image_exists(image):
        return False, f"build xong nhưng không thấy image {image}"
    log(f"    [i] OK: {image}")
    return True, f"đã build {image}"


def main() -> int:
    _utf8_stdio()
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="chỉ build target khớp tên")
    ap.add_argument("--check", action="store_true", help="chỉ in trạng thái, không build")
    ap.add_argument("--force", action="store_true", help="build lại dù image đã có")
    args = ap.parse_args()

    if not lab.docker_available():
        print(f"[!] không thấy {lab.DOCKER_BIN} trên PATH — cần Docker Desktop đang chạy.")
        return 1

    targets = sorted(p for p in (ROOT / "targets").iterdir()
                     if p.is_dir() and (p / "target.json").exists())
    if args.only:
        targets = [p for p in targets if args.only.lower() in p.name.lower()]

    bad = 0
    for target_dir in targets:
        meta = json.loads((target_dir / "target.json").read_text(encoding="utf-8"))
        pre = meta.get("prebuild") or {}
        if not pre:
            continue
        image = str(pre.get("image") or "")
        print(f"\n=== {target_dir.name} (image={image})")
        if args.check:
            state = "có sẵn" if lab.image_exists(image) else "CHƯA có"
            print(f"    [i] {state}")
            bad += 0 if lab.image_exists(image) else 1
            continue
        ok, why = ensure_prebuilt(target_dir, log=print, force=args.force)
        print(f"    {'[+]' if ok else '[!]'} {why}")
        bad += 0 if ok else 1

    print("\n[prebuild] " + ("OK — mọi image cần build đã sẵn sàng" if not bad
                             else f"{bad} image chưa sẵn sàng"))
    return 0 if not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())
