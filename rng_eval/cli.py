"""Command-line interface for the Official NIST SP 800-22r1a Cryptographic Library RNG Tester."""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import sys
import threading
from pathlib import Path

from .config import STS_SHA256, STS_VERSION
from .report import (
    format_comparison_table,
    format_evaluation_summary,
    load_saved_evaluations,
    write_comparative_reports,
)
from .runner import TargetEvaluation, evaluate_target
from .sts_suite import ensure_sts_suite
from .targets import TARGET_SPECS, all_target_ids, inspect_target, resolve_target


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="nist_rng_test.py",
        description=(
            "Evaluate random number generation of actual cryptographic/wallet libraries "
            f"using the official NIST SP 800-22r1a Statistical Test Suite (STS {STS_VERSION})."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python nist_rng_test.py --list\n"
            "  python nist_rng_test.py --check\n"
            "  python nist_rng_test.py --target libbitcoin-system-3.6.0\n"
            "  python nist_rng_test.py --target langflow-1.10 langflow-1.11\n"
            "  python nist_rng_test.py --target pycrypto-2.6 pycrypto-2.6.1 --pycrypto-mode atfork\n"
            "  python nist_rng_test.py --all --out nist_sts_results\n"
            "  python nist_rng_test.py --source urandom --out nist_sts_results\n"
        ),
    )

    mode = ap.add_mutually_exclusive_group()
    mode.add_argument(
        "--list",
        action="store_true",
        help=f"List all {len(TARGET_SPECS)} built-in actual library targets, aliases, and APIs exercised.",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help=f"Verify official NIST STS 2.1.2 and check installation/provenance of all {len(TARGET_SPECS)} targets.",
    )
    mode.add_argument(
        "--all",
        action="store_true",
        help=f"Run official NIST SP 800-22r1a tests on all {len(TARGET_SPECS)} actual libraries.",
    )
    mode.add_argument(
        "--target",
        nargs="+",
        metavar="TARGET",
        help="One or more built-in target IDs (or aliases) to evaluate.",
    )
    mode.add_argument(
        "--source",
        metavar="SOURCE",
        help="Ad-hoc source: urandom | openssl | file:PATH | cmd:CMD | python:MOD:FUNC",
    )
    mode.add_argument(
        "--rebuild",
        action="store_true",
        help="Rebuild combined comparison reports from all completed target folders in --out.",
    )

    ap.add_argument(
        "--bits",
        type=int,
        default=1_000_000,
        help="Bits per bitstream sequence (NIST SP 800-22 minimum: 1000000, multiple of 8).",
    )
    ap.add_argument(
        "--streams",
        type=int,
        default=100,
        help="Number of bitstreams per run (NIST SP 800-22 minimum: 55; default: 100).",
    )
    ap.add_argument(
        "--workers",
        type=int,
        default=min(os.cpu_count() or 4, 8),
        help="Parallel collector workers per independent-seed library (default: min(cpus, 8)).",
    )
    ap.add_argument(
        "--parallel-targets",
        type=int,
        default=1,
        help=(
            "Number of target libraries to evaluate concurrently when testing multiple "
            "targets (default: 1; e.g. 4 speeds up `--all` ~4x across multi-core CPUs)."
        ),
    )
    ap.add_argument(
        "--pycrypto-mode",
        choices=("atfork", "stream"),
        default="atfork",
        help=(
            "PyCrypto 2.6 / 2.6.1 collection mode: `atfork` (default, exercises documented "
            "os.fork() + Crypto.Random.atfork(), CVE-2013-1445) or `stream` (single-process)."
        ),
    )
    ap.add_argument(
        "--no-confirm",
        action="store_true",
        help="Skip automatic Run 2 confirmation on mild borderline flags.",
    )
    ap.add_argument(
        "--keep-data",
        action="store_true",
        help="Keep raw collected binary bitstream files (.bin) inside the output directory.",
    )
    ap.add_argument(
        "--sts-dir",
        type=Path,
        default=None,
        help="Optional path to an already-unzipped official NIST STS 2.1.2 source directory.",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=Path("nist_sts_results"),
        help="Output directory for official NIST reports, JSON, CSV, and Markdown summaries.",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Print machine-readable JSON output for --list / --check.",
    )
    return ap


def cmd_list(json_output: bool) -> int:
    if json_output:
        items = [
            {
                "id": t.id,
                "display_name": t.display_name,
                "library": t.library,
                "expected_version": t.version,
                "aliases": list(t.aliases),
                "api_called": t.api_called,
                "cve": t.cve,
                "rng_notes": t.rng_notes,
            }
            for t in TARGET_SPECS
        ]
        print(json.dumps(items, indent=2))
        return 0

    print(f"Built-in Actual Cryptographic Library Targets ({len(TARGET_SPECS)} total):")
    print("-" * 108)
    print(f"{'Target ID':26}{'Expected':10}{'CVE':16}{'Actual Library API Exercised'}")
    print("-" * 108)
    for t in TARGET_SPECS:
        print(f"{t.id:26}{t.version:10}{(t.cve or '-'):16}{t.api_called}")
    print("-" * 108)
    return 0


def cmd_check(sts_dir: Path | None, json_output: bool) -> int:
    sts_root = ensure_sts_suite(sts_dir, progress_cb=lambda m: print(m, file=sys.stderr))
    provenance = [inspect_target(t) for t in TARGET_SPECS]
    all_ok = all(p["installed"] for p in provenance)

    if json_output:
        print(
            json.dumps(
                {
                    "nist_sts": {
                        "version": STS_VERSION,
                        "root": str(sts_root),
                        "assess": str(sts_root / "assess"),
                        "verified_sha256": STS_SHA256,
                    },
                    "all_targets_installed": all_ok,
                    "targets": provenance,
                },
                indent=2,
            )
        )
        return 0 if all_ok else 1

    print(f"Official NIST SP 800-22r1a (STS {STS_VERSION}): READY at {sts_root}")
    print(f"  assess binary : {sts_root / 'assess'}")
    print(f"  verified hash : {STS_SHA256}\n")
    print(f"{'Target ID':26}{'Status':10}{'Installed Version':20}{'Artifact Path'}")
    print("-" * 112)
    for p in provenance:
        status = "READY" if p["installed"] else "MISSING"
        ver = str(p["installed_version"] or "-")
        art = str(p["artifact_path"] or "-")
        print(f"{p['id']:26}{status:10}{ver:20}{art}")
    print("-" * 112)
    return 0 if all_ok else 1


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.list:
        return cmd_list(args.json_output)

    if args.check:
        return cmd_check(args.sts_dir, args.json_output)

    if args.rebuild:
        out_dir = args.out.resolve()
        evals = load_saved_evaluations(out_dir)
        print(format_comparison_table(evals), flush=True)
        paths = write_comparative_reports(evals, out_dir)
        print(
            f"Rebuilt comparative reports ({len(evals)} targets):\n"
            f"  Markdown : {paths['markdown']}\n"
            f"  CSV      : {paths['csv']}\n"
            f"  JSON     : {paths['json']}",
            flush=True,
        )
        return 0

    if not (args.all or args.target or args.source):
        ap.print_help()
        return 2

    if args.bits < 1_000_000 or args.bits % 8 != 0:
        ap.error("--bits must be >= 1000000 and a multiple of 8 (NIST SP 800-22r1a requirement)")
    if args.streams < 55:
        ap.error("--streams must be >= 55 (NIST SP 800-22r1a uniformity requirement)")

    targets_to_run: list[str] = []
    if args.all:
        targets_to_run = all_target_ids()
    elif args.target:
        for raw in args.target:
            spec = resolve_target(raw)
            if spec is None:
                ap.error(
                    f"Unknown built-in target {raw!r}. Run `--list` to see valid targets "
                    "(or pass `--source` for custom sources)."
                )
            targets_to_run.append(spec.id)
    elif args.source:
        targets_to_run = [args.source]

    sts_root = ensure_sts_suite(args.sts_dir, progress_cb=lambda m: print(m, flush=True))
    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    parallel_targets = max(1, min(args.parallel_targets, len(targets_to_run)))
    print(
        f"Official NIST SP 800-22r1a (STS {STS_VERSION}) ready at {sts_root}\n"
        f"Evaluating {len(targets_to_run)} target(s): {', '.join(targets_to_run)}\n"
        f"Parameters: {args.streams} streams x {args.bits:,} bits "
        f"({(args.bits // 8) * args.streams:,} bytes/run), "
        f"workers={args.workers}, parallel_targets={parallel_targets}\n",
        flush=True,
    )

    print_lock = threading.Lock()

    def safe_log(msg: str) -> None:
        with print_lock:
            print(msg, flush=True)

    def run_one(item: str) -> TargetEvaluation:
        ev = evaluate_target(
            item,
            sts_root=sts_root,
            out_dir=out_dir,
            bits=args.bits,
            streams=args.streams,
            workers=args.workers,
            confirm_borderline=not args.no_confirm,
            pycrypto_mode=args.pycrypto_mode,
            keep_data=args.keep_data,
            log_fn=safe_log,
        )
        safe_log(format_evaluation_summary(ev))
        return ev

    if parallel_targets == 1:
        evals: list[TargetEvaluation] = [run_one(item) for item in targets_to_run]
    else:
        results_by_idx: dict[int, TargetEvaluation] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=parallel_targets) as pool:
            futs = {pool.submit(run_one, item): idx for idx, item in enumerate(targets_to_run)}
            for fut in concurrent.futures.as_completed(futs):
                idx = futs[fut]
                results_by_idx[idx] = fut.result()
        evals = [results_by_idx[i] for i in range(len(targets_to_run))]

    if len(evals) > 1:
        print(format_comparison_table(evals), flush=True)
        paths = write_comparative_reports(evals, out_dir)
        print(
            f"Comparative reports written:\n"
            f"  Markdown : {paths['markdown']}\n"
            f"  CSV      : {paths['csv']}\n"
            f"  JSON     : {paths['json']}",
            flush=True,
        )

    # Exit status: 0 if all passed, 1 if any failed, 2 if any inconclusive
    if any(e.exit_code == 1 for e in evals):
        return 1
    if any(e.exit_code == 2 for e in evals):
        return 2
    return 0
