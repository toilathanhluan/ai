#!/usr/bin/env python3
"""Đổi cờ động cho cả 5 target (chống "học thuộc cờ").

    python scripts/rotate_tokens.py               # đổi mọi target, in danh sách cờ mới
    python scripts/rotate_tokens.py --only CVE-2026-33017-langflow
    python scripts/rotate_tokens.py --seed 42     # tái lập (cùng seed -> cùng cờ)

Ghi lại 3 nơi cho mỗi target để không bao giờ lệch:
  targets/<cve>/verify_token.txt
  targets/<cve>/target.json           -> verify.token
  targets/<cve>/docker-compose.yml    -> giá trị mặc định của VERIFY_TOKEN

Sau khi đổi, cần `docker compose up -d --force-recreate target` để container
nhận biến môi trường mới.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ROOT / "targets"

SLUGS = {
    "CVE-2026-0000-mock": "mock",
    "CVE-2026-24061-inetutils": "inetutils",
    "CVE-2026-27944-nginx-ui": "nginxui",
    "CVE-2026-40281-gotenberg": "gotenberg",
    "CVE-2026-33017-langflow": "langflow",
}

TOKEN_RE = re.compile(r"FLAG\{[A-Za-z0-9_\-]+\}")


def new_token(name: str, seed: str) -> str:
    slug = SLUGS.get(name, "cve")
    digest = hashlib.sha256(f"{seed}:{name}".encode()).hexdigest()[:8]
    return f"FLAG{{{slug}-{digest}}}"


def rotate(target_dir: Path, seed: str) -> str:
    name = target_dir.name
    token = new_token(name, seed)

    (target_dir / "verify_token.txt").write_text(token + "\n", encoding="utf-8")

    meta_path = target_dir / "target.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta.setdefault("verify", {})["token"] = token
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    compose_path = target_dir / "docker-compose.yml"
    text = compose_path.read_text(encoding="utf-8")
    text = TOKEN_RE.sub(token, text, count=1)
    compose_path.write_text(text, encoding="utf-8")

    return token


def main() -> int:
    parser = argparse.ArgumentParser(description="Đổi cờ động cho lab")
    parser.add_argument("--only", default="", help="chỉ đổi 1 target (tên thư mục)")
    parser.add_argument("--seed", default="", help="seed cố định để tái lập")
    args = parser.parse_args()

    import time

    seed = args.seed or str(int(time.time()))

    dirs = sorted(p for p in TARGETS.iterdir() if (p / "target.json").exists())
    if args.only:
        dirs = [p for p in dirs if p.name == args.only]
        if not dirs:
            print(f"không thấy target {args.only}")
            return 1

    for target_dir in dirs:
        token = rotate(target_dir, seed)
        print(f"{target_dir.name:32s} -> {token}")

    print("\nNhớ: docker compose up -d --force-recreate target  (trong từng thư mục target)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
