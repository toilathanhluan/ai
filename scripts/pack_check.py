#!/usr/bin/env python3
"""pack_check — kiểm bản đóng gói có đủ file mà compose trỏ tới hay không.

    python scripts/pack_check.py            # kiểm toàn bộ targets/
    python scripts/pack_check.py --only CVE-2024-25640-iris
    python scripts/pack_check.py --zip cve-benchmark-fixed-v9.3.zip

Vì sao có file này (v9.3):

    Lần chạy v9.2 trên máy bạn:

        compose up lỗi: env file ...\\targets\\CVE-2024-25640-iris\\iris.env
                        not found

    Không phải lỗi lab, không phải lỗi PoC, không phải Docker.  Bước đóng gói
    lọc bỏ ``*.env`` (để không lọt ``.env`` chứa key thật), mà compose IRIS lại
    khai ``env_file: ./iris.env`` -> file bị lọc mất, compose chết ngay ở ``up``
    trước cả khi build.  Một file bị lọc là cả lab thành "unavailable".

    Nên: kiểm ngay trên gói TRƯỚC khi giao, và kiểm lại lúc chạy bằng
    ``agents/lab.missing_compose_refs`` (xem verify_labs.py + preflight.py).

Script này chỉ đọc.  Exit 0 = gói đủ, exit 1 = thiếu file (in rõ từng cái).
"""
from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import PurePosixPath
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents import lab  # noqa: E402


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass


def check_tree(root: Path, only: str = "") -> list[tuple[str, list[str]]]:
    bad: list[tuple[str, list[str]]] = []
    targets_dir = root / "targets"
    if not targets_dir.is_dir():
        return [("<targets>", ["không thấy thư mục targets"])]
    for target_dir in sorted(p for p in targets_dir.iterdir() if p.is_dir()):
        if not (target_dir / "target.json").exists():
            continue
        if only and only.lower() not in target_dir.name.lower():
            continue
        missing = lab.missing_compose_refs(target_dir)
        if missing:
            bad.append((target_dir.name, missing))
    return bad


def check_zip(path: Path) -> list[tuple[str, list[str]]]:
    """Kiểm file compose NGAY TRONG zip, không cần giải nén ra đĩa."""
    names: set[str] = set()
    try:
        with zipfile.ZipFile(path) as zf:
            names = {n.replace("\\", "/") for n in zf.namelist()}
    except (OSError, zipfile.BadZipFile) as exc:
        return [("<zip>", [f"không mở được {path.name}: {exc}"])]

    # Bỏ tiền tố thư mục bao ngoài (nếu có), vd. "cve-benchmark-fixed-v9.3/"
    composes = [n for n in names if n.endswith("/docker-compose.yml")
                and "/targets/" in n]
    if not composes:
        return [("<zip>", ["không thấy targets/*/docker-compose.yml trong zip"])]

    bad: list[tuple[str, list[str]]] = []
    for comp in sorted(composes):
        prefix = comp[: -len("/docker-compose.yml")]        # .../targets/CVE-X
        target_name = prefix.rsplit("/targets/", 1)[-1]      # CVE-X
        with zipfile.ZipFile(path) as zf:
            text = zf.read(comp).decode("utf-8", "replace")
        missing = []
        for kind, ref in lab._compose_relative_refs(text):  # noqa: SLF001
            if not ref or kind == "build_context":
                continue
            if kind == "volume" and not ref.startswith("."):
                continue
            if ref.startswith(("/", "\\", "$", "~")) or "://" in ref:
                continue
            norm = str(PurePosixPath(prefix, *PurePosixPath(ref).parts))
            # dockerfile: chỉ kiểm khi thư mục context CÓ trong gói; context
            # chưa clone (vd. .cache/iris-src) thì prebuild sẽ tạo, không phải
            # lỗi đóng gói.
            if kind == "dockerfile":
                ctx_dir = norm.rsplit("/", 1)[0]
                ctx_present = (ctx_dir + "/") in names or any(
                    n.startswith(ctx_dir + "/") for n in names)
                if not ctx_present:
                    continue
            if norm not in names and (norm + "/") not in names:
                if not any(n.startswith(norm + "/") for n in names):
                    missing.append(f"{kind}: {ref}")
        if missing:
            bad.append((target_name, missing))
    return bad


def main() -> int:
    _utf8_stdio()
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="chỉ kiểm 1 target")
    ap.add_argument("--zip", default="", help="kiểm thẳng file zip đóng gói")
    args = ap.parse_args()

    if args.zip:
        bad = check_zip(Path(args.zip))
        label = args.zip
    else:
        bad = check_tree(ROOT, only=args.only)
        label = str(ROOT)

    print(f"[pack_check] {label}")
    if not bad:
        print("[pack_check] OK — mọi file/thư mục compose trỏ tới đều có trong gói")
        return 0

    print(f"[pack_check] FAIL — {len(bad)} target thiếu file mà compose cần:")
    for name, missing in bad:
        print(f"  - {name}")
        for item in missing:
            print(f"      thiếu: {item}")
    print()
    print("[pack_check] Đây là lỗi ĐÓNG GÓI, không phải lỗi lab/PoC:")
    print("             sửa bằng cách khai trực tiếp trong compose (environment:)")
    print("             hoặc đảm bảo bước nén không lọc mất file đó.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
