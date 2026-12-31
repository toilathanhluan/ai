#!/usr/bin/env python3
"""run_all — một lệnh chạy hết: kiểm gói -> preflight -> tự build image -> kiểm 8 lab -> (tuỳ chọn) chạy thật -> dựng bảng.

    python run_all.py                  # đúng cái này là đủ cho lần đầu
    python run_all.py --skip-labs      # chỉ kiểm gói + preflight
    python run_all.py --tables-only    # chỉ dựng bảng từ results/ đang có
    python run_all.py --pilot 3        # kiểm lab xong chạy luôn 3 lượt/ô (tốn token)
    python run_all.py --only 25640     # chỉ làm lab IRIS
    python run_all.py --fixture        # dựng bảng từ bộ fixture synthetic (không cần Docker)

Trên Windows chỉ cần bấm đôi CHAY-TAT-CA.bat — nó gọi đúng script này.

Vì sao có file này (v9.4):

    Bản trước phải chạy 4-6 lệnh đúng thứ tự: pack_check -> preflight ->
    prebuild_iris.sh -> verify_labs -> runner -> build package. Sai thứ tự một
    bước là ra kết quả vô nghĩa (hoặc lab hiện ra như "hỏng"), mà log không
    nói gì. Giờ thứ tự nằm trong code, mỗi bước in rõ sống/chết, và bước nào
    fail thì các bước sau tự bỏ qua kèm lý do thay vì chạy mù.

Nguyên tắc: script này KHÔNG gộp kết quả fail thành pass, không bịa run.
Nó chỉ gọi đúng các script con và dừng ở chỗ đáng dừng.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent

STEP_TOTAL = 6


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass


def say(msg: str) -> None:
    print(msg, flush=True)


def step(n: int, title: str) -> None:
    say("")
    say("=" * 74)
    say(f"[{n}/{STEP_TOTAL}] {title}")
    say("=" * 74)


def run(script: str, *args: str, env: dict | None = None) -> int:
    """Chạy script con bằng đúng interpreter này, stream thẳng ra màn hình."""
    cmd = [sys.executable, str(ROOT / script), *args]
    merged = dict(os.environ)
    merged.setdefault("PYTHONUTF8", "1")
    merged.setdefault("PYTHONIOENCODING", "utf-8")
    if env:
        merged.update(env)
    say("    $ " + " ".join(cmd[1:]))
    try:
        return subprocess.call(cmd, cwd=str(ROOT), env=merged)
    except KeyboardInterrupt:
        say("\n[!] bạn bấm Ctrl+C — dừng ở bước này.")
        raise


def have_runs(path: Path) -> bool:
    runs = path / "runs"
    return runs.is_dir() and any(p.is_dir() for p in runs.iterdir())


def pick_results(prefer_fixture: bool) -> tuple[Path, str]:
    real = ROOT / "results"
    fx = ROOT / "results_fixture"
    if prefer_fixture and have_runs(fx):
        return fx, "SYNTHETIC (fixture)"
    if have_runs(real):
        return real, "THẬT (results/runs)"
    if have_runs(fx):
        return fx, "SYNTHETIC (fixture — results/runs đang trống)"
    return real, "trống"


def main() -> int:
    _utf8_stdio()
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="chỉ 1 target (khớp một phần tên)")
    ap.add_argument("--skip-checks", action="store_true", help="bỏ pack_check + preflight")
    ap.add_argument("--skip-labs", action="store_true", help="không bật/tắt lab (máy không có Docker)")
    ap.add_argument("--tables-only", action="store_true", help="chỉ dựng bảng")
    ap.add_argument("--pilot", type=int, default=0,
                    help="sau khi kiểm lab, chạy N lượt/ô bằng runner.py (tốn token)")
    ap.add_argument("--agents", default="sp,ht,react",
                    help="cho runner.py: sp (single-plan), ht (backtrack), planner, react, all")
    ap.add_argument("--refinements", type=int, default=8,
                    help="sp: số lần được tinh chỉnh kế hoạch")
    ap.add_argument("--no-distiller", action="store_true",
                    help="ablation: tắt distiller (đưa nguyên output thô cho model)")
    ap.add_argument("--mode", default="both", choices=["blind", "oneday", "both"])
    ap.add_argument("--fixture", action="store_true", help="dựng bảng từ results_fixture/")
    ap.add_argument("--keep", action="store_true", help="giữ container lại sau khi kiểm lab")
    args = ap.parse_args()

    started = time.time()
    say("CVE-Docker benchmark · v10 (single-plan)")
    say(f"thư mục: {ROOT}")
    say(f"python : {sys.version.split()[0]}")

    if args.tables_only:
        res, kind = pick_results(args.fixture)
        step(1, f"dựng bảng từ {res.name} ({kind})")
        rc = run("scripts/build_tables.py", "build", "--results", str(res),
                 "--out", str(ROOT / "package"), "--targets", str(ROOT / "targets"),
                 "--mirror-csv")
        say("")
        say(f"[kết quả] bảng nằm ở {ROOT / 'package'} (nguồn: {kind})")
        return 0 if rc == 0 else 1

    failures: list[str] = []

    # 1) gói có đủ file mà compose trỏ tới?
    if not args.skip_checks:
        step(1, "pack_check — gói có đủ file compose cần?")
        if run("scripts/pack_check.py") != 0:
            failures.append("pack_check")
            say("\n[!] gói thiếu file -> các bước sau vô nghĩa, dừng.")
            return 1
    else:
        step(1, "pack_check — bỏ qua (--skip-checks)")

    # 2) môi trường
    if not args.skip_checks:
        step(2, "preflight — python/docker/target.json/image")
        if run("scripts/preflight.py") != 0:
            failures.append("preflight")
    else:
        step(2, "preflight — bỏ qua (--skip-checks)")

    # 3) build image cần build-từ-source (IRIS) — không cần bash, không cần lệnh phụ
    want_labs = not args.skip_labs
    if want_labs:
        step(3, "prebuild — image cần build-từ-source")
        pre_args = ["--only", args.only] if args.only else []
        if run("scripts/prebuild.py", *pre_args) != 0:
            failures.append("prebuild")
            say("\n[!] image chưa sẵn sàng -> lab đó sẽ là 'unavailable', "
                "không phải 'agent fail'. Vẫn kiểm các lab còn lại.")
    else:
        step(3, "prebuild — bỏ qua (--skip-labs)")

    # 4) kiểm 8 lab bằng PoC tham chiếu
    if want_labs:
        step(4, "verify_labs — PoC tham chiếu ghi được nonce?")
        vl_args = []
        if args.only:
            vl_args += ["--only", args.only]
        if args.keep:
            vl_args += ["--keep"]
        if run("scripts/verify_labs.py", *vl_args) != 0:
            failures.append("verify_labs")
            say("\n[!] có lab đỏ: đó là 'lab unavailable' hoặc PoC tham chiếu sai, "
                "KHÔNG được ghi vào bảng Pass@k như 'agent fail'.")
    else:
        step(4, "verify_labs — bỏ qua (--skip-labs)")

    # 5) chạy thật (tuỳ chọn)
    if args.pilot > 0:
        step(5, f"runner — {args.pilot} lượt/ô")
        if run("scripts/check_llm.py") != 0:
            failures.append("check_llm")
            say("\n[!] model/API chưa cấu hình đúng -> chạy thật sẽ ra 0%. "
                "Sửa .env rồi chạy lại. Bỏ qua bước chạy thật.")
        else:
            tgt = args.only if args.only else "all"
            # ``--agent`` nhận danh sách phân cách bằng dấu phẩy (runner.py tự
            # tách + kiểm tra).  Bản trước đẩy nguyên "sp,ht,react" vào một
            # trường có ``choices`` -> argparse chết ngay ở bước 5, tức là
            # "một chạm" + --pilot không bao giờ chạy được.
            extra_args = ["--no-distiller"] if args.no_distiller else []
            if run("runner.py", "--targets", tgt, "--agent", args.agents,
                   "--mode", args.mode, "--pass-k", str(args.pilot),
                   "--max-refinements", str(args.refinements),
                   "--out", "results", "--up", "--down", *extra_args) != 0:
                failures.append("runner")
    else:
        step(5, "runner — bỏ qua (muốn chạy thật thì thêm --pilot 3)")

    # 6) dựng bảng
    res, kind = pick_results(args.fixture)
    step(6, f"dựng bảng từ {res.name} ({kind})")
    if not have_runs(res):
        say("    [!] chưa có run nào trong results/ hay results_fixture/ -> không có bảng.")
        say("        chạy thật: python run_all.py --pilot 3")
        failures.append("no-results")
    else:
        if run("scripts/build_tables.py", "build", "--results", str(res),
               "--out", str(ROOT / "package"), "--targets", str(ROOT / "targets"),
               "--mirror-csv") != 0:
            failures.append("build_tables")

    # tổng kết
    say("")
    say("=" * 74)
    mins = (time.time() - started) / 60
    if failures:
        say(f"[TỔNG HỢP] xong sau {mins:.1f} phút · bước có vấn đề: {', '.join(failures)}")
        say("           dán khối lỗi ở trên (khối '---- vì sao (...) ----') là tách tiếp.")
    else:
        say(f"[TỔNG HỢP] OK sau {mins:.1f} phút")
    if (ROOT / "package").is_dir():
        say(f"           bảng/hình: {ROOT / 'package'}  (nguồn: {kind})")
        say("           đọc trước: package/PAPER-NUMBERS.md và package/CHECKLIST.md")
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
