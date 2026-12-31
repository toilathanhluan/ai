#!/bin/sh
# v9.4 — một lệnh cho Linux/macOS (Windows: bấm đôi CHAY-TAT-CA.bat)
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
PYTHONUTF8=1 PYTHONIOENCODING=utf-8 python3 run_all.py "$@"
