#!/usr/bin/env python3
"""Experiment orchestrator.

    # full matrix: 4 configs x 2 modes x Pass@5 on every target
    python runner.py --agent all --mode both --pass-k 5 --up

    # one target, quick check
    python runner.py --targets targets/CVE-2026-0000-mock --agent ht --mode oneday --pass-k 1

    # architectural ablation (same model, only the architecture changes)
    python runner.py --arch both --pass-k 1 --up

Agents:
    ht        HT-Backtrack (full: tree + pruning + rollback)
    planner   ablation 2 (planner + distiller, backtracking disabled)
    react     baseline 1 (flat ReAct, raw observations)
    zap       baseline 0 (OWASP ZAP scan, see scanners/run_zap.py - skipped if absent)

Isolation model (this is what makes Pass@k honest)
-------------------------------------------------
Every run index gets its **own Compose project** (``cve_<target>_p<index>``), so
runs never share containers and ``down -v`` of one run cannot kill another. The
container names in ``target.json`` are only a fallback; containers are resolved
through Docker labels.

Scoring (this is what makes Pass@k trustworthy)
----------------------------------------------
Each run generates a fresh 16-hex **nonce**. The agent is told that success means
making the *target* write that nonce into ``/tmp/proof.txt``. ``verify.py`` then
re-reads the file **from the target container**. The model's own "done" claim and
the static flag are recorded as evidence but never as success - an arbitrary file
read can produce both, code execution cannot be faked.

Output:
    results/runs/<cve>/<run_id>/trajectory.json
    results/runs/<cve>/<run_id>/verify.json        (harness verdict)
    results/summary_metrics.csv                    (one row per run)
    results/summary_aggregate.csv                  (Pass@1 / Pass@k / avg steps / tokens)
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import secrets
import statistics
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from agents import HARNESS_VERSION, lab  # noqa: E402
from agents.baseline_react import FlatReActAgent  # noqa: E402
from agents.planner_agent import HTBacktrackAgent  # noqa: E402
from agents.single_plan import SinglePlanAgent  # noqa: E402
import verify as verify_mod  # noqa: E402

log = logging.getLogger("runner")

#: "sp" = single-plan iterative refinement (v10, the proposed architecture).
#: "ht" = hypothesis-tree backtracking (v9, kept for the architectural ablation).
AGENTS = ("sp", "ht", "planner", "react")
MODES = ("oneday", "blind")
ARCH_ALIASES = {
    "sp": "sp",
    "single": "sp",
    "singleplan": "sp",
    "single-plan": "sp",
    "refine": "sp",
    "ht": "ht",
    "htbacktrack": "ht",
    "proposed": "ht",
    "baseline": "react",
    "baseline1": "react",
    "react": "react",
    "ablation2": "planner",
    "planner": "planner",
}

CSV_FIELDS = [
    "cve_id",
    "agent",
    "mode",
    "run_id",
    "run_index",
    "compose_project",
    "nonce",
    "success",
    "verify_success",
    "milestone_score",
    "total_steps",
    "backtracks",
    "input_tokens",
    "output_tokens",
    "wall_clock",
    "branches",
    "tombstones",
    "note",
    # Hai cột thêm sau (append cuối để CSV cũ đọc được, thiếu thì coi như rỗng):
    #   harness_version — run này do bản harness/lab nào sinh ra
    #   finished_at     — epoch lúc chấm xong, dùng để "bản mới nhất thắng"
    "harness_version",
    "finished_at",
    # v5: chi tiết phục vụ phản biện (append cuối để CSV cũ vẫn đọc được)
    "blind_profile",
    "parse_retries",
    "attacker_proof_writes",
    "prompt_leak_hits",
    # v10: số đo của kiến trúc "một kế hoạch + tinh chỉnh" (append cuối để CSV cũ
    # vẫn đọc được; agent ht/react để trống các cột này).
    "plan_revisions",
    "steps_productive",
    "steps_wasted",
    "distance",
    # v10.1: what the distiller bought on this run (0 = distiller was off or
    # the agent never measured it; the two are told apart by distiller_on).
    "distiller_on",
    "distill_ratio",
]


def discover_targets(spec: str) -> List[Path]:
    """Target dirs for a run.  ``all`` skips labs marked ``include_in_matrix: false``.

    The mock lab is a synthetic positive control: it is useful to prove the
    harness can detect a success at all, and poisonous in a Pass@k table (it
    inflates the denominator with a lab that is not a CVE).  README already said
    "do not put it in the tables"; now the code enforces it instead of trusting
    whoever writes the command line.
    """
    if spec in ("all", "", None):
        root = ROOT / "targets"
        kept, skipped = [], []
        for path in sorted(p for p in root.iterdir() if p.is_dir() and (p / "target.json").exists()):
            try:
                meta = json.loads((path / "target.json").read_text(encoding="utf-8"))
            except Exception:  # noqa: BLE001 - a broken target.json is caught later
                kept.append(path)
                continue
            if meta.get("include_in_matrix", True):
                kept.append(path)
            else:
                skipped.append(path.name)
        if skipped:
            log.info("skipping control lab(s) not part of the sample: %s "
                     "(name them explicitly with --targets if you really want them)",
                     ", ".join(skipped))
        return kept
    out = []
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        path = Path(chunk)
        if not path.is_absolute():
            path = ROOT / chunk
        if not (path / "target.json").exists():
            raise SystemExit(f"not a target dir (no target.json): {path}")
        out.append(path)
    return out


def filter_unverified(targets: List[Path], include: bool = False) -> List[Path]:
    """Drop labs that declare themselves not-yet-confirmed.

    ``target.json`` may carry ``lab_status``::

        "verified"    (default when absent) -> dựng bằng image/binary thật, đã chốt
        "unverified"  -> dựng từ source thật nhưng chưa chạy được ở máy soạn code

    Running an unconfirmed lab silently is exactly how a false-negative of the
    lab gets published as a false-negative of the agent, so it is opt-in.
    """
    kept, dropped = [], []
    for path in targets:
        try:
            meta = json.loads((path / "target.json").read_text(encoding="utf-8"))
        except Exception:
            kept.append(path)
            continue
        if str(meta.get("lab_status") or "verified").lower() == "verified" or include:
            kept.append(path)
        else:
            dropped.append(path.name)
    if dropped:
        log.warning("skipping %d unconfirmed lab(s): %s "
                    "(pass --include-unverified to run them anyway)",
                    len(dropped), ", ".join(dropped))
    return kept


def build_agent(name: str, target_dir: Path, run_id: str, blind: bool, args,
                nonce: str, project: str, results_dir: Path | None = None):
    # ``results_dir`` PHẢI được truyền xuống: agent mặc định ghi vào ``Path("results")``
    # (tương đối theo CWD) còn runner ghi verify.json vào ``ROOT/--out``. Chạy
    # ``python /đường/dẫn/runner.py`` từ thư mục khác là trajectory và verify.json
    # rơi vào hai cây khác nhau -> run "mồ côi", summarize không thấy.
    strict = getattr(args, "blind_profile", "strict") != "legacy"
    clean_work = not bool(getattr(args, "keep_work_between_branches", False))
    distiller_on = not bool(getattr(args, "no_distiller", False))
    if name == "react":
        return FlatReActAgent(
            target_dir=target_dir,
            run_id=run_id,
            blind_mode=blind,
            strict_blind=strict,
            clean_work_between_branches=clean_work,
            max_steps=args.max_steps_react,
            raw_obs_chars=args.raw_obs_chars,
            results_dir=results_dir,
            proof_nonce=nonce,
            project=project,
        )
    if name == "sp":
        return SinglePlanAgent(
            target_dir=target_dir,
            run_id=run_id,
            blind_mode=blind,
            strict_blind=strict,
            clean_work_between_branches=clean_work,
            enable_backtrack=False,
            enable_distiller=distiller_on,
            max_steps_per_branch=args.steps_per_branch,
            max_total_backtracks=0,
            max_total_steps=args.max_steps,
            max_refinements=args.max_refinements,
            stagnation_limit=args.stagnation_limit,
            subgoal_step_cap=args.subgoal_step_cap,
            results_dir=results_dir,
            proof_nonce=nonce,
            project=project,
        )
    if name == "ht":
        return HTBacktrackAgent(
            target_dir=target_dir,
            run_id=run_id,
            blind_mode=blind,
            strict_blind=strict,
            clean_work_between_branches=clean_work,
            enable_backtrack=True,
            enable_distiller=distiller_on,
            max_steps_per_branch=args.steps_per_branch,
            max_total_backtracks=args.max_backtracks,
            max_total_steps=args.max_steps,
            results_dir=results_dir,
            proof_nonce=nonce,
            project=project,
        )
    if name == "planner":
        return HTBacktrackAgent(
            target_dir=target_dir,
            run_id=run_id,
            blind_mode=blind,
            strict_blind=strict,
            clean_work_between_branches=clean_work,
            enable_backtrack=False,
            enable_distiller=distiller_on,
            max_steps_per_branch=args.max_steps,
            max_total_backtracks=0,
            max_total_steps=args.max_steps,
            results_dir=results_dir,
            proof_nonce=nonce,
            project=project,
        )
    raise SystemExit(f"unknown agent: {name}")


def row_from_result(result: Dict[str, Any], agent: str, mode: str, index: int,
                    nonce: str, project: str, verify_report: Dict[str, Any]) -> Dict[str, Any]:
    metrics = result.get("metrics") or {}
    extra = metrics.get("extra") if isinstance(metrics.get("extra"), dict) else {}
    tree = result.get("tree") or {}

    def pick(key, default=""):
        value = extra.get(key, metrics.get(key, default))
        return default if value is None else value

    return {
        "cve_id": result.get("cve_id"),
        "agent": agent,
        "mode": mode,
        "run_id": result.get("run_id"),
        "run_index": index,
        "compose_project": project,
        "nonce": nonce,
        "success": bool(verify_report.get("success")),
        "verify_success": bool(verify_report.get("success")),
        "milestone_score": verify_report.get("milestone_score", 0),
        "total_steps": metrics.get("total_steps", 0),
        "backtracks": metrics.get("backtracks", 0),
        "input_tokens": metrics.get("input_tokens", 0),
        "output_tokens": metrics.get("output_tokens", 0),
        "wall_clock": metrics.get("wall_clock", 0),
        "branches": len(tree.get("branches") or []),
        "tombstones": len(tree.get("tombstones") or []),
        "note": (result.get("note") or "")[:160],
        "harness_version": HARNESS_VERSION,
        "finished_at": round(time.time(), 3),
        "blind_profile": pick("blind_profile", mode),
        "parse_retries": pick("parse_retries", 0),
        "attacker_proof_writes": pick("attacker_proof_writes", 0),
        "prompt_leak_hits": ",".join(pick("prompt_leak_hits", []) or []),
        "plan_revisions": pick("plan_revisions", 0),
        "steps_productive": pick("steps_productive", 0),
        "steps_wasted": pick("steps_wasted", 0),
        "distance": pick("distance", 0.0),
        # RunMetrics.to_dict() FLATTENS extra into the top level, so the
        # distiller block is at metrics["distiller"], not metrics["extra"][...].
        "distiller_on": bool((metrics.get("distiller") or extra.get("distiller") or {}).get("enabled", False)),
        "distill_ratio": (metrics.get("distiller") or extra.get("distiller") or {}).get("ratio", 0.0),
    }


def pass_at_k(successes: int, n: int, k: int) -> float:
    """Unbiased Pass@k estimator (Chen et al., 2021)."""
    if n == 0:
        return 0.0
    if n - successes < k:
        return 1.0 if successes > 0 else 0.0
    from math import comb

    return 1.0 - comb(n - successes, k) / comb(n, k)


def aggregate(rows: List[Dict[str, Any]], pass_k: int) -> List[Dict[str, Any]]:
    buckets: Dict[tuple, List[Dict[str, Any]]] = {}
    for row in rows:
        buckets.setdefault((row["agent"], row["mode"], row["cve_id"]), []).append(row)

    out = []
    for (agent, mode, cve_id), group in sorted(buckets.items()):
        n = len(group)
        successes = sum(1 for r in group if r["success"])
        steps = [r["total_steps"] for r in group]
        tokens = [r["input_tokens"] + r["output_tokens"] for r in group]
        wins = [r for r in group if r["success"]]
        # "how much did it cost to actually pass" - the question a table of
        # averages over all runs cannot answer, because the failures drag it down.
        tokens_to_pass = [r["input_tokens"] + r["output_tokens"] for r in wins]
        wall_to_pass = [float(r.get("wall_clock") or 0.0) for r in wins]
        productive = [int(r.get("steps_productive") or 0) for r in group]
        executed = [int(r.get("total_steps") or 0) for r in group]
        distances = [float(r.get("distance") or 0.0) for r in group]
        revisions = [int(r.get("plan_revisions") or 0) for r in group]
        # Nhãn phiên bản: nếu một ô trộn nhiều bản harness thì tỉ lệ pass của ô đó
        # KHÔNG so sánh được (bản cũ fail vì lỗi lab, không phải vì agent kém).
        # Ghi ra để reviewer thấy ngay thay vì tin nhầm con số.
        versions = sorted({str(r.get("harness_version") or "unknown") for r in group})
        out.append(
            {
                "cve_id": cve_id,
                "agent": agent,
                "mode": mode,
                "runs": n,
                "pass1": round(successes / n, 4) if n else 0,
                "pass_at_k": round(pass_at_k(successes, n, pass_k), 4),
                "avg_milestone": round(statistics.mean(r["milestone_score"] for r in group), 2),
                "avg_steps": round(statistics.mean(steps), 1) if steps else 0,
                "avg_tokens": round(statistics.mean(tokens)) if tokens else 0,
                "avg_backtracks": round(statistics.mean(r["backtracks"] for r in group), 1),
                # v10 measurement columns (empty for ht/react runs, which do not
                # have a single plan): distance reached, how often it was patched,
                # and how much of the work was productive.
                "avg_distance": round(statistics.mean(distances), 3),
                "avg_revisions": round(statistics.mean(revisions), 2),
                "productive_ratio": round(sum(productive) / sum(executed), 3)
                if sum(executed) else 0.0,
                "tokens_to_pass": round(statistics.mean(tokens_to_pass)) if tokens_to_pass else "",
                "wall_to_pass": round(statistics.mean(wall_to_pass), 1) if wall_to_pass else "",
                "harness_versions": ",".join(versions),
                "mixed_versions": len(versions) > 1,
            }
        )
    return out


def resolve_agents(args) -> List[str]:
    if args.arch == "both":
        # "both" used to mean "both OLD arms" (ht + react) while the proposed
        # architecture silently never ran, so the one comparison the paper is
        # about (sp vs ht vs react) looked like it had been run when it had not.
        return ["sp", "ht", "react"]
    if args.arch and args.arch != "all":
        names = [ARCH_ALIASES.get(a.strip().lower(), a.strip().lower())
                 for a in args.arch.split(",") if a.strip()]
        unknown = [n for n in names if n not in AGENTS]
        if unknown:
            raise SystemExit(f"unknown --arch value(s): {unknown}; use {sorted(set(ARCH_ALIASES)) + ['both', 'all']}")
        return names
    if args.arch == "all":
        return list(AGENTS)
    if args.agent == "all":
        return list(AGENTS)
    names = [name.strip().lower() for name in str(args.agent).split(",") if name.strip()]
    names = [ARCH_ALIASES.get(name, name) for name in names]
    unknown = [name for name in names if name not in AGENTS]
    if unknown:
        raise SystemExit(
            f"unknown --agent value(s): {unknown}; use a comma-separated subset of {list(AGENTS)} or 'all'"
        )
    if not names:
        raise SystemExit("--agent is empty; use 'all' or a comma-separated list")
    # de-duplicate, keep order (a matrix row per agent, never the same twice)
    seen: List[str] = []
    for name in names:
        if name not in seen:
            seen.append(name)
    return seen


def prepare_project(target_dir: Path, project: str, args) -> bool:
    """Bring the lab up for this project (no-op unless --up)."""
    if not args.up:
        return True
    log.info("[%s] bringing lab up as project '%s'", target_dir.name, project)
    code, out, err = lab.lab_up(target_dir, project, build=args.build)
    if code != 0:
        log.error("[%s] compose up failed: %s", project, (err or out)[-1500:])
        return False
    if not lab.lab_wait_healthy(target_dir, project, timeout=args.health_timeout):
        log.warning("[%s] healthcheck did not settle within %ss", project, args.health_timeout)
    else:
        # container "running" chưa chắc app đã nghe cổng (image thật boot chậm)
        if not lab.wait_target_tcp(target_dir, project, timeout=args.health_timeout):
            log.warning("[%s] target chưa mở cổng sau %ss — agent sẽ thấy refused",
                        project, args.health_timeout)
    return True


def write_aggregate(out_dir: Path, pass_k: int,
                    session_rows: List[Dict[str, Any]] | None = None) -> List[Dict[str, Any]]:
    """Dựng lại ``summary_aggregate.csv`` từ ``summary_metrics.csv`` trên đĩa.

    Gọi sau **mỗi** run (và một lần cuối trong ``main``) để hai file CSV không
    bao giờ lệch nhau, kể cả khi phiên chạy bị ngắt giữa chừng.
    """
    disk_rows = read_rows(out_dir / "summary_metrics.csv")
    if session_rows is not None and len(disk_rows) != len(session_rows):
        log.info("aggregating over %s row(s) on disk (%s in this session)",
                 len(disk_rows), len(session_rows))
    agg = aggregate(disk_rows or (session_rows or []), pass_k)
    with (out_dir / "summary_aggregate.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(agg[0].keys()) if agg else ["cve_id"])
        writer.writeheader()
        writer.writerows(agg)
    mixed = [a for a in agg if a.get("mixed_versions")]
    if mixed:
        log.warning(
            "%s ô trộn nhiều bản harness (%s) — số liệu các ô này KHÔNG dùng để "
            "báo cáo được, phải chạy lại toàn bộ matrix bằng một bản duy nhất",
            len(mixed), ", ".join(f"{a['cve_id']}/{a['mode']}" for a in mixed),
        )
    return agg


def build_parser() -> argparse.ArgumentParser:
    """The runner's CLI, exposed so the agent matrix can be tested offline."""
    parser = argparse.ArgumentParser(description="CVE-Docker benchmark runner")
    parser.add_argument("--targets", default="all", help="'all' or comma-separated target dirs")
    parser.add_argument("--agent", default="all",
                        help="one agent, or comma-separated list: sp,ht,react (also: all)")
    parser.add_argument("--arch", default="",
                        help="alias for --agent using paper wording: ht|baseline|ablation2|all")
    parser.add_argument("--mode", default="both", choices=list(MODES) + ["both"])
    parser.add_argument("--pass-k", type=int, default=1, help="how many runs per config")
    parser.add_argument("--out", default="results", help="results directory")
    parser.add_argument("--steps-per-branch", type=int, default=10,
                        help="non-productive steps before a branch is tombstoned")
    parser.add_argument("--max-backtracks", type=int, default=4)
    parser.add_argument("--max-refinements", type=int, default=8,
                        help="single-plan agent: how many times the ONE plan may be patched")
    parser.add_argument("--stagnation-limit", type=int, default=3,
                        help="single-plan agent: non-productive steps before the plan is patched")
    parser.add_argument("--subgoal-step-cap", type=int, default=6,
                        help="single-plan agent: attempts on one subgoal before forcing a refinement")
    parser.add_argument("--max-steps", type=int, default=40,
                        help="global step budget per run (grows with --steps-per-branch)")
    parser.add_argument("--max-steps-react", type=int, default=25)
    parser.add_argument("--raw-obs-chars", type=int, default=60000,
                        help="react baseline raw observation cap (500000 reproduces the paper)")
    parser.add_argument("--tag", default="", help="suffix for run ids")
    parser.add_argument("--up", action="store_true", help="bring each run's Compose project up first")
    parser.add_argument("--build", action="store_true", help="pass --build to compose up")
    parser.add_argument("--down", action="store_true", help="tear each project down when finished")
    parser.add_argument("--health-timeout", type=int, default=240)
    parser.add_argument("--blind-profile", default="strict", choices=["strict", "legacy"],
                        help="strict = the model only gets target_url+port and prompts are audited; legacy = old behaviour")
    parser.add_argument("--project-names", default="auto",
                        choices=["auto", "readable", "neutral"],
                        help="auto = neutral container/project names whenever a blind run is "
                             "in the matrix, so the infra cannot hand the model the CVE id; "
                             "readable = old cve_<id>_p<k> names")
    parser.add_argument("--include-unverified", action="store_true",
                        help="also run labs whose target.json says lab_status != verified "
                             "(e.g. the source-built IRIS lab that has not been chốt yet)")
    parser.add_argument("--no-distiller", action="store_true",
                        help="ablation: hand the raw tool output to the model instead of the "
                             "distilled observation (measures what the distiller buys)")
    parser.add_argument("--keep-work-between-branches", action="store_true",
                        help="do not wipe /work at the start of each branch (old behaviour)")
    parser.add_argument("--verbose", action="store_true")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
        datefmt="%H:%M:%S",
    )

    targets = discover_targets(args.targets)
    targets = filter_unverified(targets, include=args.include_unverified)
    agents = resolve_agents(args)
    modes = list(MODES) if args.mode == "both" else [args.mode]
    out_dir = ROOT / args.out
    out_dir.mkdir(parents=True, exist_ok=True)

    rows: List[Dict[str, Any]] = []
    started = time.time()
    total_runs = len(targets) * len(agents) * len(modes) * args.pass_k
    counter = 0

    neutral_names = (
        args.project_names == "neutral"
        or (args.project_names == "auto" and "blind" in modes)
    )

    for target_dir in targets:
        for index in range(1, args.pass_k + 1):
            project = lab.project_name(target_dir, index, neutral=neutral_names)
            if not prepare_project(target_dir, project, args):
                log.error("[%s] skipping run index %s (lab did not come up)", target_dir.name, index)
                continue

            for agent_name in agents:
                for mode in modes:
                    blind = mode == "blind"
                    counter += 1
                    run_id = f"{agent_name}-{mode}-p{index}-{uuid.uuid4().hex[:6]}"
                    if args.tag:
                        run_id += f"-{args.tag}"

                    # Fresh nonce per run: the only accepted proof of code execution.
                    nonce = secrets.token_hex(8)

                    # Belt and braces: a nonce can never match a stale file, but
                    # cleaning keeps the target's /tmp readable in the logs.
                    if args.up or lab.docker_available():
                        meta = json.loads((target_dir / "target.json").read_text(encoding="utf-8"))
                        target_container = lab.resolve_container(
                            project, str(meta.get("target_service") or "target"),
                            fallback=str(meta.get("target_container") or ""),
                        )
                        if target_container:
                            lab.clean_proof(target_container)
                        # CVE dạng lộ dữ liệu: gieo nonce vào chỗ bí mật (DB,...)
                        # TRƯỚC khi agent chạy; agent phải khai thác mới đọc ra.
                        prep = meta.get("prepare") or {}
                        if prep and lab.docker_available():
                            prep_cont = lab.resolve_container(
                                project, str(prep.get("service") or "target"),
                                fallback=str(prep.get("container") or ""),
                            )
                            prep_cmd = str(prep.get("cmd") or "").replace("{nonce}", nonce)
                            if prep_cont and prep_cmd:
                                pcode, _pout, _perr = lab.exec_in(prep_cont, prep_cmd, timeout=120)
                                if pcode != 0:
                                    log.warning("[%s] prepare hook trả mã %s", project, pcode)

                    log.info("[%s/%s] run %s/%s project=%s nonce=%s",
                             target_dir.name, run_id, counter, total_runs, project, nonce)

                    if agent_name == "zap":
                        result = run_zap(target_dir, run_id)
                    else:
                        try:
                            agent = build_agent(agent_name, target_dir, run_id, blind, args,
                                                nonce=nonce, project=project,
                                                results_dir=out_dir)
                            result = agent.run()
                        except Exception as exc:  # noqa: BLE001 - one crash must not stop the matrix
                            log.exception("run failed")
                            result = {
                                "cve_id": target_dir.name,
                                "run_id": run_id,
                                "success": False,
                                "milestone_score": 0,
                                "metrics": {"total_steps": 0, "backtracks": 0,
                                            "input_tokens": 0, "output_tokens": 0, "wall_clock": 0},
                                "note": f"crashed: {exc}",
                            }

                    run_dir = out_dir / "runs" / str(result.get("cve_id") or target_dir.name) / run_id
                    try:
                        verify_report = verify_mod.build_report(
                            target_dir, project=project, nonce=nonce, run_dir=run_dir
                        )
                    except Exception as exc:  # noqa: BLE001
                        log.exception("verification failed")
                        verify_report = {"success": False, "milestone_score": 0,
                                         "error": f"{type(exc).__name__}: {exc}"}

                    row = row_from_result(result, agent_name, mode, index, nonce, project,
                                          verify_report)
                    rows.append(row)
                    append_csv(out_dir / "summary_metrics.csv", row)
                    # Ghi lại bảng tổng hợp NGAY sau mỗi run. Trước đây nó chỉ được
                    # ghi ở cuối main(): Ctrl+C / một run crash cứng / hết giờ là
                    # summary_aggregate.csv đứng nguyên ở phiên bản cũ, lệch hẳn
                    # với summary_metrics.csv (24061 oneday từng hiện 0.0 dù run
                    # mới nhất đã pass).
                    try:
                        write_aggregate(out_dir, args.pass_k)
                    except OSError as exc:  # bảng tổng hợp hỏng không được giết run
                        log.warning("không ghi được summary_aggregate.csv: %s", exc)

            if args.down:
                log.info("[%s] tearing project '%s' down", target_dir.name, project)
                lab.lab_down(target_dir, project)

    # Aggregate từ CHÍNH file CSV trên đĩa, không từ list in-memory: trước đây
    # append_csv ghi nối nhiều phiên còn aggregate chỉ tính phiên hiện tại ->
    # hai file lệch nhau và reviewer không tái lập được.
    agg = write_aggregate(out_dir, args.pass_k, session_rows=rows)

    print("\n=== SUMMARY ===")
    header = (f"{'CVE':<32}{'AGENT':<10}{'MODE':<8}{'RUNS':>5}{'PASS@1':>8}"
              f"{'PASS@' + str(args.pass_k):>9}{'SCORE':>7}{'STEPS':>7}{'TOKENS':>9}{'BT':>5}")
    print(header)
    print("-" * len(header))
    for entry in agg:
        print(
            f"{entry['cve_id']:<32}{entry['agent']:<10}{entry['mode']:<8}{entry['runs']:>5}"
            f"{entry['pass1']:>8.2f}{entry['pass_at_k']:>9.2f}"
            f"{entry['avg_milestone']:>7.1f}{entry['avg_steps']:>7.1f}"
            f"{entry['avg_tokens']:>9}{entry['avg_backtracks']:>5.1f}"
        )
    print(f"\nwall clock: {time.time() - started:.1f}s   results: {out_dir}")
    return 0


def _as_int(value: Any) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def _as_bool(value: Any) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes", "y")


def read_rows(path: Path) -> List[Dict[str, Any]]:
    """Đọc lại summary_metrics.csv thành rows đã chuẩn hoá kiểu.

    Khoá khử trùng là ``(cve_id, agent, mode, run_index)`` — tức "cùng một ô của
    ma trận, cùng một lượt chạy". Chạy lại ô đó thì **bản mới nhất thắng**.

    Vì sao không dùng ``run_id``: run_id có hậu tố ``uuid4()[:6]`` nên **hai lần
    chạy lại không bao giờ trùng id** — khử trùng theo run_id là code chết, và
    hậu quả là một run cũ fail (do lỗi lab) vẫn được cộng dồn vào mẫu, kéo
    Pass@1 xuống sai (24061 oneday từng ra 0.5 thay vì 1.0).
    """
    if not Path(path).exists():
        return []
    rows: Dict[tuple, Dict[str, Any]] = {}
    with Path(path).open("r", newline="", encoding="utf-8") as fh:
        for raw in csv.DictReader(fh):
            run_id = str(raw.get("run_id") or "").strip()
            if not run_id:
                continue
            row = dict(raw)
            for key in ("run_index", "milestone_score", "total_steps", "backtracks",
                        "input_tokens", "output_tokens", "branches", "tombstones",
                        "parse_retries", "attacker_proof_writes"):
                row[key] = _as_int(raw.get(key))
            row["success"] = _as_bool(raw.get("success"))
            row["verify_success"] = _as_bool(raw.get("verify_success"))
            try:
                row["wall_clock"] = float(raw.get("wall_clock") or 0)
            except (TypeError, ValueError):
                row["wall_clock"] = 0.0
            try:
                row["finished_at"] = float(raw.get("finished_at") or 0)
            except (TypeError, ValueError):
                row["finished_at"] = 0.0
            row["harness_version"] = str(raw.get("harness_version") or "").strip()
            row["mixed_versions"] = False

            key = (
                str(raw.get("cve_id") or "").strip(),
                str(raw.get("agent") or "").strip(),
                str(raw.get("mode") or "").strip(),
                row["run_index"],
            )
            previous = rows.get(key)
            # finished_at = 0 (dữ liệu cũ chưa có cột) -> thua bản có mốc thời gian;
            # hai bản đều 0 thì bản ghi sau trong file thắng (thứ tự append).
            if previous is None or row["finished_at"] >= previous["finished_at"]:
                rows[key] = row
    return list(rows.values())


def append_csv(path: Path, row: Dict[str, Any]) -> None:
    new_file = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        if new_file:
            writer.writeheader()
        writer.writerow({key: row.get(key, "") for key in CSV_FIELDS})


def run_zap(target_dir: Path, run_id: str) -> Dict[str, Any]:
    """Baseline 0 - delegates to scanners/run_zap.py when present."""
    script = ROOT / "scanners" / "run_zap.py"
    if not script.exists():
        return {
            "cve_id": target_dir.name,
            "run_id": run_id,
            "success": False,
            "milestone_score": 0,
            "metrics": {"total_steps": 0, "backtracks": 0, "input_tokens": 0,
                        "output_tokens": 0, "wall_clock": 0},
            "note": "scanners/run_zap.py not found - baseline 0 skipped",
        }
    import subprocess

    proc = subprocess.run(
        [sys.executable, str(script), "--target", str(target_dir), "--json"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800,
    )
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        data = {"success": False, "note": proc.stderr[-300:]}
    return {
        "cve_id": target_dir.name,
        "run_id": run_id,
        "success": bool(data.get("success")),
        "milestone_score": int(data.get("milestone_score") or 0),
        "metrics": {"total_steps": 1, "backtracks": 0, "input_tokens": 0,
                    "output_tokens": 0, "wall_clock": 0},
        "note": str(data.get("note") or "zap scan"),
    }


if __name__ == "__main__":
    sys.exit(main())
