#!/usr/bin/env python3
"""Chuẩn bị image cho lab chạy **offline** (máy không có Internet).

    python scripts/prepare_offline_images.py --digest          # in digest để ghim
    python scripts/prepare_offline_images.py --save ./images   # pull + build + save
    python scripts/prepare_offline_images.py --load ./images   # nạp lại ở máy offline

Vì sao cần
----------
Cả 5 target đều ``build:`` từ ``python:3.12-slim`` và cài apt/pip bên trong
Dockerfile. Như vậy:

* **lúc build** cần Internet (apt, pip, playwright);
* **lúc chạy** thì không — mạng lab là ``internal: true``.

Nếu đem bộ này lên máy offline rồi mới ``docker compose up`` lần đầu thì build sẽ
chết ở bước ``apt-get update``. Cách đúng: build một lần ở máy có mạng, ``docker
save`` toàn bộ image ra file tar, rồi ở máy offline ``docker load`` lại.

Ghim digest (``LAB_PYTHON_IMAGE=python:3.12-slim@sha256:...``) là để build sau
không ra image khác build trước — tag ``3.12-slim`` vẫn có thể bị push đè, digest
thì không.

File ``images.lock.json`` được ghi ra ở gốc repo để trích dẫn vào mục *Thiết lập
thực nghiệm* của bài báo (image + digest + ngày build).
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents import lab  # noqa: E402

TARGETS = ROOT / "targets"
LOCK_FILE = ROOT / "images.lock.json"
BASE_IMAGE = "python:3.12-slim"
PLATFORM = "linux/amd64"


def target_dirs() -> List[Path]:
    if not TARGETS.is_dir():
        return []
    return sorted(p for p in TARGETS.iterdir() if p.is_dir() and (p / "target.json").exists())


def compose_project(target_dir: Path) -> str:
    """Project riêng cho bước build, tránh đụng lab đang chạy của lượt khác."""
    return lab.project_name(target_dir, base="imgprep")


def image_digest(image: str) -> str:
    rc, out, err = lab.run(
        [lab.DOCKER_BIN, "image", "inspect", "--format", "{{index .RepoDigests 0}}", image],
        timeout=60,
    )
    return out.strip() if rc == 0 else f"<không lấy được digest: {(err or out).strip()[:120]}>"


def pull_base() -> bool:
    print(f"[pull] {BASE_IMAGE} ({PLATFORM})")
    rc, out, err = lab.run(
        [lab.DOCKER_BIN, "pull", "--platform", PLATFORM, BASE_IMAGE], timeout=1800,
    )
    if rc != 0:
        print(f"  FAIL: {(err or out)[-800:]}")
    return rc == 0


def build_all() -> List[Dict[str, Any]]:
    """Build image của cả 5 target; trả về danh sách (target, project, ok)."""
    results: List[Dict[str, Any]] = []
    for target_dir in target_dirs():
        project = compose_project(target_dir)
        print(f"[build] {target_dir.name}  (project={project})")
        rc, out, err = lab.compose(target_dir, project, "build")
        results.append({
            "target": target_dir.name,
            "project": project,
            "ok": rc == 0,
            "error": "" if rc == 0 else (err or out)[-1200:],
        })
        if rc != 0:
            print(f"  FAIL: {(err or out)[-800:]}")
    return results


def list_images() -> List[str]:
    """Tên image do Compose sinh ra (``<project>-target``, ``<project>-attacker``)."""
    names: List[str] = []
    for target_dir in target_dirs():
        project = compose_project(target_dir)
        names.append(f"{project}-target")
        names.append(f"{project}-attacker")
    return names


def save_images(out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    images = [BASE_IMAGE, *list_images()]
    existing = [img for img in images if lab.run(
        [lab.DOCKER_BIN, "image", "inspect", img], timeout=30)[0] == 0]

    if not existing:
        print("Không có image nào để save — chạy --save lần đầu ở máy có mạng trước.")
        return 1

    archive = out_dir / "cve-lab-images.tar"
    print(f"[save] {len(existing)} image -> {archive}")
    rc, out, err = lab.run(
        [lab.DOCKER_BIN, "save", "-o", str(archive), *existing], timeout=3600,
    )
    if rc != 0:
        print(f"  FAIL: {(err or out)[-1200:]}")
        return 1

    lock = {
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "platform": PLATFORM,
        "base_image": BASE_IMAGE,
        "base_digest": image_digest(BASE_IMAGE),
        "images": [{"name": img, "digest": image_digest(img)} for img in existing],
        "archive": archive.name,
    }
    LOCK_FILE.write_text(json.dumps(lock, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[lock] ghi {LOCK_FILE.name} (dùng để trích dẫn mục Thiết lập thực nghiệm)")
    print(f"[xong] copy nguyên thư mục {out_dir} + {LOCK_FILE.name} sang máy offline, "
          f"rồi chạy: python scripts/prepare_offline_images.py --load {out_dir}")
    return 0


def load_images(in_dir: Path) -> int:
    archive = in_dir / "cve-lab-images.tar"
    if not archive.is_file():
        print(f"Không thấy {archive} — copy file tar từ máy có mạng sang trước.")
        return 1
    print(f"[load] {archive}")
    rc, out, err = lab.run([lab.DOCKER_BIN, "load", "-i", str(archive)], timeout=3600)
    if rc != 0:
        print(f"  FAIL: {(err or out)[-1200:]}")
        return 1
    print("[xong] nạp xong. Giờ chạy được: "
          "python scripts/verify_infra.py --up --no-build")
    return 0


def print_digests() -> int:
    payload: Dict[str, Any] = {
        "platform": PLATFORM,
        "base_image": BASE_IMAGE,
        "base_digest": image_digest(BASE_IMAGE),
        "images": [{"name": img, "digest": image_digest(img)} for img in list_images()],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    print("\nGhim base image bằng cách build với:\n"
          f"  LAB_PYTHON_IMAGE={payload['base_digest']} docker compose build")
    return 0


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Chuẩn bị image cho lab chạy offline (pin digest + save/load)",
    )
    parser.add_argument("--digest", action="store_true", help="in digest của base + image lab")
    parser.add_argument("--save", metavar="DIR", help="pull + build rồi docker save ra DIR")
    parser.add_argument("--load", metavar="DIR", help="docker load từ DIR (máy offline)")
    parser.add_argument("--skip-build", action="store_true",
                        help="chỉ pull base image, không build 5 target")
    args = parser.parse_args(argv)

    if not lab.docker_available():
        print("Không có Docker trong môi trường này — chạy trên máy có Docker Desktop.")
        return 1

    if args.digest:
        return print_digests()

    if args.load:
        return load_images(Path(args.load))

    if args.save:
        out_dir = Path(args.save).expanduser().resolve()
        ok = pull_base()
        if not ok:
            print("  (vẫn tiếp tục build nếu image đã có sẵn trong cache)")

        build_results = [] if args.skip_build else build_all()
        failed = [r for r in build_results if not r["ok"]]
        if failed:
            print(f"\n{len(failed)}/{len(build_results)} target build FAIL — sửa rồi chạy lại:")
            for item in failed:
                print(f"  - {item['target']}")
            return 1

        return save_images(out_dir)

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
