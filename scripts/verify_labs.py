#!/usr/bin/env python3
"""Tự kiểm từng lab: bật lab -> chạy PoC tham chiếu -> chấm bằng verify.py -> tắt.

Đây là lưới an toàn cho các lab dùng **image thật**: một lab chỉ được coi là
"dùng được" khi chính PoC tham chiếu của nó ghi được nonce (hoặc đọc được bí mật
mà harness gieo).  Không có bước này thì mọi false-negative của agent đều có thể
là lỗi lab, và số liệu của bạn nhiễm đúng cái bug mà bản mock trước đây mắc phải.

    python scripts/verify_labs.py                # tất cả target có target.json
    python scripts/verify_labs.py --only CVE-2026-24061-inetutils
    python scripts/verify_labs.py --keep         # không down lab (để soi tay)

Mã trả về: 0 nếu mọi lab PASS, 1 nếu có lab FAIL.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents import lab  # noqa: E402
import verify as verify_mod  # noqa: E402


def targets(only: str) -> list[Path]:
    root = ROOT / "targets"
    found = sorted(p for p in root.iterdir() if p.is_dir() and (p / "target.json").exists())
    if only:
        found = [p for p in found if only in p.name]
    return found


def run_poc(target_dir: Path, project: str, nonce: str) -> tuple[bool, str]:
    poc = target_dir / "solution" / "exploit.py"
    if not poc.exists():
        return False, "không có solution/exploit.py"
    meta = json.loads((target_dir / "target.json").read_text(encoding="utf-8"))
    attacker = lab.resolve_container(project, str(meta.get("attacker_service") or "attacker"))
    if not attacker:
        return False, "không resolve được container attacker"
    lab.exec_in(attacker, "mkdir -p /work/poc", timeout=30)
    # encoding=utf-8 + errors=replace: trên Windows mặc định là cp1252 và một
    # byte UTF-8 trong output của docker là đủ để reader thread chết, làm
    # ``cp.stderr`` thành None (đúng lỗi "NoneType is not subscriptable").
    cp = subprocess.run(
        [lab.DOCKER_BIN, "cp", str(poc), f"{attacker}:/work/poc/exploit.py"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
    )
    if cp.returncode != 0:
        return False, f"docker cp lỗi: {(cp.stderr or '').strip()[:200]}"
    url = str(meta.get("target_url") or "")
    code, out, err = lab.exec_in(
        attacker,
        f"python3 /work/poc/exploit.py --nonce {nonce} {url}",
        timeout=600,
    )
    full = (out or "").strip()
    if len(full) > 12000:
        full = "...(cắt bớt)...\n" + full[-12000:]
    tail = full
    if code != 0:
        return False, f"PoC exit {code}\n{tail}\n{err.strip()[:200]}"
    return True, tail



def run_prepare(target_dir: Path, project: str, nonce: str, meta: dict) -> tuple[bool, str]:
    """Chạy hook ``prepare`` giống runner.py (gieo nonce vào chỗ bí mật).

    Không có bước này thì lab kiểu "lộ dữ liệu" (XSS đọc case admin-only, SQLi
    đọc bảng riêng) không bao giờ PASS: nonce chưa tồn tại ở phía nạn nhân.
    """
    prep = meta.get("prepare") or {}
    if not prep:
        return True, "no prepare hook"
    service = str(prep.get("service") or "target")
    cmd = str(prep.get("cmd") or "").replace("{nonce}", nonce)
    if not cmd:
        return True, "empty prepare cmd"
    container = lab.resolve_container(project, service, fallback=str(prep.get("container") or ""))
    if not container:
        return False, f"không resolve được container '{service}'"
    code, out, err = lab.exec_in(container, cmd, timeout=180)
    tail = "\n".join(((out or "").strip() or (err or "").strip()).splitlines()[-4:])
    return code == 0, tail


def _utf8_stdio() -> None:
    """Windows console mặc định cp1252 -> print tiếng Việt là crash/`?`."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass


def _dump(target_dir: Path, project: str, args, reason: str) -> None:
    """In ps + logs ngay tại chỗ FAIL (v9).

    Không có khối này thì mỗi lần FAIL phải bật lại lab bằng tay mới biết
    container chết vì gì — đó là lý do bản v8 fail 8/8 mà không nói được
    cái nào là lỗi lab, cái nào là lỗi PoC.
    """
    if not args.logs:
        return
    print(f"    ---- vì sao ({reason}) ----")
    for line in lab.ps_snapshot(target_dir, project).splitlines():
        print(f"    | {line}")
    for line in lab.logs_snapshot(target_dir, project, args.logs).splitlines()[-args.logs * 3:]:
        print(f"    | {line}")


def main() -> int:
    _utf8_stdio()
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="lọc theo tên target")
    ap.add_argument("--keep", action="store_true", help="giữ lab lại sau khi kiểm")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--logs", type=int, default=40,
                    help="số dòng log mỗi service in ra khi lab FAIL (0 = tắt)")
    ap.add_argument("--rebuild", action="store_true",
                    help="build lại image (mặc định: chỉ build cái còn thiếu)")
    ap.add_argument("--reuse", action="store_true",
                    help="dùng lại container đang có (mặc định: dọn sạch trước khi kiểm)")
    ap.add_argument("--no-autobuild", dest="autobuild", action="store_false",
                    help="không tự build image cần build-từ-source (mặc định: tự build)")
    args = ap.parse_args()

    if not lab.docker_available():
        print(f"[!] không thấy {lab.DOCKER_BIN} trên PATH — script này phải chạy trên máy có Docker.")
        return 1
    arch_code, arch_out, _ = lab.run([lab.DOCKER_BIN, "version", "--format",
                                      "{{.Server.Arch}}"], timeout=30)
    print(f"[i] docker server arch = {arch_out.strip() or '?'} (lab ghim linux/amd64)")
    if arch_code != 0 or (arch_out.strip() and "amd64" not in arch_out):
        print("[!] kiến trúc không phải amd64 -> mọi image sẽ chạy qua emulation, "
              "chậm 5-10x. Không sai kết quả, nhưng đừng tưởng lab treo.")
    if os.environ.get("WITH_BROWSER", "0") not in ("", "0"):
        print("[!] WITH_BROWSER đang bật -> image attacker kéo thêm Chromium "
              "(+7-15 phút build). Chỉ cần khi kiểm lab XSS: unset WITH_BROWSER.")

    lab.build_attacker_image(ROOT, force=args.rebuild, log=print)

    rows = []
    for target_dir in targets(args.only):
        project = lab.project_name(target_dir, 1)
        nonce = secrets.token_hex(8)
        name = target_dir.name
        print(f"\n=== {name} (project={project}, nonce={nonce})")
        t0 = time.time()
        # v9.2 — lab cần build từ source (IRIS) mà chưa build: báo SKIP kèm
        # đúng một lệnh cần chạy, thay vì để compose rơi về "pull image" và
        # hiện ra như thể lab hỏng.
        meta0 = json.loads((target_dir / "target.json").read_text(encoding="utf-8"))
        pre = meta0.get("prebuild") or {}
        if pre:
            img = str(pre.get("image") or "")
            if args.autobuild:
                # v9.4 — tự build (clone + vá pip toolchain + docker build) ngay
                # tại đây.  Trước v9.4 chỗ này in "SKIP, chạy bash prebuild_iris.sh"
                # và người dùng phải nhớ chạy tay đúng thứ tự; quên là lab hiện
                # ra như lab hỏng.
                print(f"    [i] image {img} chưa có -> tự build (lần đầu 15-25 phút)")
                sys.path.insert(0, str(ROOT / "scripts"))
                import prebuild as prebuild_mod  # noqa: PLC0415
                ok_build, why = prebuild_mod.ensure_prebuilt(target_dir, log=print)
                if not ok_build:
                    rows.append((name, "FAIL", f"lab unavailable — build image lỗi: {why}"))
                    print(f"    [!] {why}")
                    continue
            else:
                src = ROOT / str(pre.get("source_dir") or "")
                if img and not lab.image_exists(img) and not src.exists():
                    script = str(pre.get("script") or "scripts/prebuild_*.sh")
                    print(f"    [!] chưa có image {img} và chưa có source -> SKIP")
                    print(f"    [i] build một lần: python scripts/prebuild.py --only {name}")
                    print(f"    [i] (hoặc bỏ --no-autobuild để harness tự build)")
                    rows.append((name, "SKIP", f"chưa build image {img} (--no-autobuild)"))
                    continue
        # v9.3 — compose trỏ tới file không có trong gói (v9.2: ./iris.env bị
        # bước nén lọc mất) thì ``up`` chết ngay và log trông như lab hỏng.
        # Kiểm trước, báo đúng loại lỗi, khỏi build/pull vô ích.
        missing_refs = lab.missing_compose_refs(target_dir)
        if missing_refs:
            print("    [!] gói lab thiếu file mà compose cần (lỗi đóng gói, "
                  "không phải lỗi lab/PoC):")
            for item in missing_refs:
                print(f"        thiếu: {item}")
            print("    [i] kiểm lại toàn bộ gói: python scripts/pack_check.py")
            rows.append((name, "FAIL",
                         "gói thiếu file compose cần: " + ", ".join(missing_refs)
                         + " (lab unavailable — không tính là agent fail)"))
            continue
        # v9.1: container sót từ lần chạy trước làm PASS giả (compose up dùng lại,
        # proof/nonce cũ khớp).  Dọn trước, trừ khi người dùng chủ động --reuse.
        if not args.reuse:
            lab.reset_project(target_dir, project, log=print)
        # v9: build=True chỉ khi được yêu cầu.  Compose tự build service có
        # `build:` mà image chưa tồn tại, nên lần đầu vẫn đúng, lần sau nhanh.
        code, out, err = lab.lab_up(target_dir, project, build=args.rebuild)
        if code != 0:
            rows.append((name, "FAIL", f"compose up lỗi: {(err or out).strip()[:200]}"))
            _dump(target_dir, project, args, "compose up")
            continue
        if not lab.lab_wait_healthy(target_dir, project, timeout=args.timeout):
            rows.append((name, "FAIL", "container không running"))
            _dump(target_dir, project, args, "wait healthy")
            lab.lab_down(target_dir, project)
            continue
        # v9.2 — container "Up" nhưng app chết & bị dựng lại: nếu không phát
        # hiện ở đây thì nó hiện ra dưới dạng "cổng không mở" / "PoC refused".
        crash = lab.crash_loop_reason(project)
        if crash:
            rows.append((name, "FAIL", f"crash-loop: {crash}"))
            _dump(target_dir, project, args, "crash-loop")
            lab.lab_down(target_dir, project)
            continue
        meta_pre = json.loads((target_dir / "target.json").read_text(encoding="utf-8"))
        ready_spec = meta_pre.get("ready") or {}
        ok_ready, ready_why = lab.wait_http_ready(target_dir, project, timeout=args.timeout)
        if not ok_ready and ready_spec:
            rows.append((name, "FAIL", f"target chưa sẵn sàng: {ready_why}"))
            _dump(target_dir, project, args, "ready")
            lab.lab_down(target_dir, project)
            continue
        if not lab.wait_target_tcp(target_dir, project, timeout=args.timeout):
            rows.append((name, "FAIL", "target không mở cổng"))
            _dump(target_dir, project, args, "wait tcp")
            lab.lab_down(target_dir, project)
            continue
        # service one-shot (seed) phải xong trước khi PoC chạy
        wait_for = [str(s) for s in (meta_pre.get("wait_for") or [])]
        if wait_for:
            ok_seed, seed_why = lab.wait_service_exit(target_dir, project, wait_for,
                                                      timeout=min(args.timeout, 600))
            if not ok_seed:
                rows.append((name, "FAIL", f"seed chưa xong: {seed_why}"))
                _dump(target_dir, project, args, "seed")
                lab.lab_down(target_dir, project)
                continue
        print(f"    [i] lab sẵn sàng sau {time.time() - t0:.0f}s")

        meta = json.loads((target_dir / "target.json").read_text(encoding="utf-8"))
        ok_prep, prep_out = run_prepare(target_dir, project, nonce, meta)
        if not ok_prep:
            print(f"    [!] prepare hook: {prep_out}")

        # v9.1 — proof phải TRỐNG trước khi PoC chạy.  Nếu nonce của run này đã
        # nằm sẵn trong proof thì "PASS" không chứng minh gì: đó là dấu hiệu
        # container/proof còn sót từ lần trước (đúng ca làm mock PASS giả).
        proof_container = lab.resolve_container(
            project, str(meta.get("verify", {}).get("proof_service")
                         or meta.get("target_service") or "target"),
            fallback=str(meta.get("target_container") or ""),
        )
        # v9.2 — dọn proof TRƯỚC khi PoC chạy. Nonce là duy nhất nên proof cũ
        # không khớp được, nhưng proof rác còn sót làm log/verify khó đọc và
        # che mất ca "lab bẩn" (đúng bug làm mock PASS giả ở v9).
        if proof_container and not lab.clean_proof(proof_container):
            print("    [!] không xoá được proof cũ (bỏ qua, nonce vẫn là duy nhất)")
        pre_proof = lab.read_proof(proof_container) if proof_container else ""
        if pre_proof and nonce in pre_proof:
            rows.append((name, "FAIL", "proof đã chứa nonce TRƯỚC khi PoC chạy (lab bẩn)"))
            print("    [!] proof đã chứa nonce trước khi PoC chạy -> lab không sạch, bỏ qua")
            _dump(target_dir, project, args, "proof bẩn")
            if not args.keep:
                lab.lab_down(target_dir, project)
            continue

        ok_poc, poc_out = run_poc(target_dir, project, nonce)
        report = verify_mod.build_report(target_dir, project=project, nonce=nonce)
        ok = bool(report.get("success"))
        detail = ("PASS" if ok else "FAIL") + f" · milestone={report.get('milestone_score')}"
        if not ok_poc:
            detail += " · PoC lỗi"
            # verify khớp nhưng chính PoC tham chiếu nói "không được" -> mâu thuẫn.
            # Không được ghi PASS trong trường hợp này (xem FIX-v9.1).
            if ok:
                ok = False
                detail = (f"FAIL · milestone={report.get('milestone_score')} · "
                          f"verify khớp nonce nhưng PoC tham chiếu exit!=0 (nghi lab bẩn)")
        print(f"    {detail}")
        # v9.2 — PoC FAIL mà chỉ in 6 dòng cuối thì không thể tách lỗi:
        # ca hertzbeat 401 nằm ở khối [login] phía trên và bị cắt mất.  FAIL
        # thì in đủ (tối đa 80 dòng); PASS chỉ cần 6 dòng.
        poc_lines = (poc_out or "").splitlines()
        shown = poc_lines if not ok else poc_lines[-6:]
        if not ok and len(shown) > 80:
            print(f"    | ... ({len(shown) - 80} dòng đầu bị bỏ, xem trực tiếp bằng "
                  f"docker exec)")
            shown = shown[-80:]
        for line in shown:
            print(f"    | {line}")
        if ok and proof_container:
            snippet = lab.read_proof(proof_container).strip()[:120]
            print(f"    [i] proof trong {proof_container}: {snippet!r}")
        rows.append((name, "PASS" if ok else "FAIL", detail))
        if not ok:
            _dump(target_dir, project, args, detail)
        if not args.keep:
            lab.lab_down(target_dir, project)

    print("\n================ TỔNG HỢP ================")
    width = max((len(r[0]) for r in rows), default=10)
    passed = 0
    skipped = 0
    for name, status, detail in rows:
        print(f"{name.ljust(width)}  {status}  {detail}")
        passed += status == "PASS"
        skipped += status == "SKIP"
    total = len(rows) - skipped
    line = f"\n{passed}/{total} lab PASS"
    if skipped:
        line += f"  (+{skipped} SKIP: lab chưa build, không tính là fail)"
    print(line)
    return 0 if passed == total and total else 1


if __name__ == "__main__":
    raise SystemExit(main())
