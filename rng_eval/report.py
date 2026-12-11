"""Console tables, JSON, CSV, and Markdown report generation for NIST SP 800-22 evaluations."""
from __future__ import annotations

import csv
import json
from pathlib import Path

from .config import STS_OFFICIAL_URL, STS_SHA256, STS_VERSION
from .runner import TargetEvaluation
from .sts_suite import STSRunResult, parse_sts_report
from .targets import TARGET_BY_ID, all_target_ids


def format_run_table(run: STSRunResult, title: str) -> str:
    lines = [
        f"\n{title}",
        f"{'NIST SP 800-22 Test':26}{'Subtests':>9}{'Flagged':>9}{'Severe':>8}{'Worst Pass Rate':>18}{'Min Unif P':>13}",
        "-" * 83,
    ]
    for cat in run.categories:
        if cat.worst_passed is not None and cat.worst_total > 0:
            rate_str = f"{cat.worst_passed}/{cat.worst_total}"
        else:
            rate_str = "N/A"
        unif_str = f"{cat.min_uniformity_p:.6f}" if cat.min_uniformity_p is not None else "----"
        lines.append(
            f"{cat.test:26}{cat.subtests:>9}{cat.flagged:>9}{cat.severe:>8}{rate_str:>18}{unif_str:>13}"
        )
    lines.append("-" * 83)
    lines.append(
        f"{'TOTAL':26}{len(run.rows):>9}{len(run.flagged_ids):>9}{len(run.severe_ids):>8}"
    )
    return "\n".join(lines)


def format_evaluation_summary(ev: TargetEvaluation) -> str:
    parts = [
        "=" * 83,
        f"TARGET:  {ev.display_name} ({ev.target_id})",
        f"VERSION: {ev.installed_version or 'unknown'} | API: {ev.api_called}",
    ]
    if ev.cve:
        parts.append(f"CVE:     {ev.cve}")
    parts.append(f"NOTES:   {ev.rng_notes}")
    for run in ev.runs:
        parts.append(format_run_table(run, f"Run {run.run_number} ({run.streams} x {run.bits_per_stream:,} bits)"))
    parts.append(f"\nVERDICT: {ev.verdict}  (collect={ev.collect_seconds:.1f}s, sts={ev.sts_seconds:.1f}s)")
    if ev.severe_ids:
        sample = ", ".join(ev.severe_ids[:8])
        more = f" (+{len(ev.severe_ids) - 8} more)" if len(ev.severe_ids) > 8 else ""
        parts.append(f"  Severe failures ({len(ev.severe_ids)}/188): {sample}{more}")
    if ev.repeated_ids:
        parts.append(f"  Repeated borderline flags across runs: {', '.join(ev.repeated_ids)}")
    if ev.verdict == "PASS":
        parts.append(
            "  No statistical defect detected by NIST SP 800-22r1a. "
            "(Note: statistical tests cannot prove cryptographic unpredictability.)"
        )
    parts.append(f"  Artifacts: {ev.out_dir}")
    parts.append("=" * 83)
    return "\n".join(parts)


def format_comparison_table(evals: list[TargetEvaluation]) -> str:
    lines = [
        "\n" + "=" * 112,
        f"NIST SP 800-22r1a (Official STS {STS_VERSION}) Comparative Summary",
        "=" * 112,
        f"{'Target':26}{'Version':16}{'Verdict':14}{'Run1 Flag':>10}{'Run1 Sev':>10}{'Runs':>6}{'Time(s)':>9}  {'Primary API / Notes'}",
        "-" * 112,
    ]
    for ev in evals:
        r1 = ev.runs[0]
        ver = (ev.installed_version or "-")[:15]
        flag_s = f"{len(r1.flagged_ids)}/188"
        sev_s = f"{len(r1.severe_ids)}/188"
        note = ev.cve if ev.cve else ev.api_called[:36]
        lines.append(
            f"{ev.target_id:26}{ver:16}{ev.verdict:14}{flag_s:>10}{sev_s:>10}"
            f"{len(ev.runs):>6}{ev.total_seconds:>9.1f}  {note}"
        )
    lines.append("=" * 112)
    return "\n".join(lines)


def write_comparative_reports(evals: list[TargetEvaluation], out_dir: Path) -> dict[str, Path]:
    """Write combined JSON, CSV, and Markdown comparison reports to `out_dir`."""
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Combined JSON
    json_path = out_dir / "comparison_summary.json"
    json_path.write_text(
        json.dumps(
            {
                "nist_suite": {
                    "name": "NIST SP 800-22r1a Statistical Test Suite",
                    "version": STS_VERSION,
                    "official_url": STS_OFFICIAL_URL,
                    "archive_sha256": STS_SHA256,
                },
                "targets_evaluated": len(evals),
                "results": [e.to_dict() for e in evals],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 2. CSV
    csv_path = out_dir / "comparison_summary.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "target_id",
            "display_name",
            "installed_version",
            "cve",
            "verdict",
            "bits_per_stream",
            "streams",
            "runs",
            "run1_flagged",
            "run1_severe",
            "final_severe_count",
            "repeated_flags_count",
            "collect_seconds",
            "sts_seconds",
            "api_called",
        ])
        for ev in evals:
            r1 = ev.runs[0]
            writer.writerow([
                ev.target_id,
                ev.display_name,
                ev.installed_version or "",
                ev.cve or "",
                ev.verdict,
                ev.bits_per_stream,
                ev.streams,
                len(ev.runs),
                len(r1.flagged_ids),
                len(r1.severe_ids),
                len(ev.severe_ids),
                len(ev.repeated_ids),
                round(ev.collect_seconds, 2),
                round(ev.sts_seconds, 2),
                ev.api_called,
            ])

    # 3. Markdown report
    md_path = out_dir / "comparison_report.md"
    md: list[str] = [
        f"# NIST SP 800-22r1a (Official STS {STS_VERSION}) Cryptographic Library RNG Evaluation",
        "",
        f"- **Official Test Suite**: NIST SP 800-22r1a Statistical Test Suite (`sts-{STS_VERSION}`)",
        f"- **Official Source**: {STS_OFFICIAL_URL}",
        f"- **Verified Archive SHA-256**: `{STS_SHA256}`",
        "",
        "## Summary Results",
        "",
        "| Target | Installed Version | CVE | Verdict | Run 1 Flagged (/188) | Run 1 Severe (/188) | Runs | API Exercised |",
        "|---|---|---|---|---:|---:|---:|---|",
    ]
    for ev in evals:
        r1 = ev.runs[0]
        md.append(
            f"| `{ev.target_id}` | `{ev.installed_version or '-'}` | {ev.cve or '-'} | "
            f"**{ev.verdict}** | {len(r1.flagged_ids)} | {len(r1.severe_ids)} | "
            f"{len(ev.runs)} | `{ev.api_called}` |"
        )

    md.extend(["", "## Per-Library Details & NIST Category Breakdown", ""])
    for ev in evals:
        md.append(f"### {ev.display_name} (`{ev.target_id}`) — **{ev.verdict}**")
        md.append("")
        md.append(f"- **Installed Version**: `{ev.installed_version or 'unknown'}`")
        md.append(f"- **Actual API Called**: `{ev.api_called}`")
        if ev.cve:
            md.append(f"- **Associated CVE**: `{ev.cve}`")
        md.append(f"- **RNG Notes**: {ev.rng_notes}")
        md.append(
            f"- **Parameters**: {ev.streams} streams × {ev.bits_per_stream:,} bits "
            f"({ev.bytes_per_run:,} bytes/run), collect={ev.collect_seconds:.1f}s, STS={ev.sts_seconds:.1f}s"
        )
        if ev.severe_ids:
            sample = ", ".join(f"`{x}`" for x in ev.severe_ids[:10])
            extra = f" (+{len(ev.severe_ids) - 10} more)" if len(ev.severe_ids) > 10 else ""
            md.append(f"- **Severe Failures ({len(ev.severe_ids)}/188)**: {sample}{extra}")
        if ev.repeated_ids:
            md.append(
                f"- **Repeated Borderline Flags**: "
                + ", ".join(f"`{x}`" for x in ev.repeated_ids)
            )
        md.append("")
        r_last = ev.runs[-1]
        md.append(
            f"| NIST SP 800-22 Test (Run {r_last.run_number}) | Subtests | Flagged | Severe | Worst Pass Rate | Min Uniformity P-Value |"
        )
        md.append("|---|---:|---:|---:|---:|---:|")
        for cat in r_last.categories:
            rate = (
                f"{cat.worst_passed}/{cat.worst_total}"
                if cat.worst_passed is not None and cat.worst_total > 0
                else "N/A"
            )
            unif = f"{cat.min_uniformity_p:.6f}" if cat.min_uniformity_p is not None else "----"
            md.append(
                f"| {cat.test} | {cat.subtests} | {cat.flagged} | {cat.severe} | {rate} | {unif} |"
            )
        md.append("")

    md.extend([
        "## Cryptographic Interpretation Note",
        "",
        "> A **PASS** on NIST SP 800-22r1a indicates no statistical bias was detected across the 15 test categories "
        "(188 statistics). It does **not** prove cryptographic security: non-cryptographic PRNGs such as Mersenne Twister "
        "(`std::mt19937` / `std::mt19937_64` / Python `random`) initialized with a weak 32-bit seed (e.g., Milk Sad "
        "CVE-2023-39910, Trust Wallet 3.1.0 CVE-2023-31290, Profanity 1.60 CVE-2022-40181, Langflow 1.10) are designed "
        "to pass statistical uniformity tests while remaining catastrophically predictable.",
    ])
    md_path.write_text("\n".join(md) + "\n", encoding="utf-8")

    return {"json": json_path, "csv": csv_path, "markdown": md_path}


def load_saved_evaluations(out_dir: Path) -> list[TargetEvaluation]:
    """Load all saved TargetEvaluations from `<out_dir>/<target_id>/summary.json` in canonical order."""
    evals: list[TargetEvaluation] = []
    seen: set[str] = set()

    ordered_dirs = [out_dir / tid for tid in all_target_ids() if (out_dir / tid / "summary.json").is_file()]
    for sub in sorted(out_dir.iterdir()):
        if sub.is_dir() and (sub / "summary.json").is_file() and sub not in ordered_dirs:
            ordered_dirs.append(sub)

    for tdir in ordered_dirs:
        d = json.loads((tdir / "summary.json").read_text(encoding="utf-8"))
        tid = d["target_id"]
        if tid in seen:
            continue
        seen.add(tid)
        runs: list[STSRunResult] = []
        for r in d["runs"]:
            rn = r["run_number"]
            rfile = tdir / f"finalAnalysisReport_run{rn}.txt"
            runs.append(
                parse_sts_report(
                    rfile.read_text(encoding="utf-8"),
                    rn,
                    r["bits_per_stream"],
                    r["streams"],
                    rfile,
                )
            )
        spec = TARGET_BY_ID.get(tid)
        cve = spec.cve if spec is not None else d.get("cve")
        rng_notes = spec.rng_notes if spec is not None else d["rng_notes"]
        display_name = spec.display_name if spec is not None else d["display_name"]
        api_called = spec.api_called if spec is not None else d["api_called"]

        ev = TargetEvaluation(
            target_id=tid,
            display_name=display_name,
            library=d["library"],
            installed_version=d.get("installed_version"),
            api_called=api_called,
            cve=cve,
            rng_notes=rng_notes,
            verdict=d["verdict"],
            exit_code=d["exit_code"],
            bits_per_stream=d["bits_per_stream"],
            streams=d["streams"],
            bytes_per_run=d["bytes_per_run"],
            pycrypto_mode=d.get("pycrypto_mode"),
            collect_seconds=d["collect_seconds"],
            sts_seconds=d["sts_seconds"],
            total_seconds=d["total_seconds"],
            severe_ids=d.get("severe_ids", []),
            repeated_ids=d.get("repeated_ids", []),
            runs=runs,
            out_dir=str(tdir),
            timestamp_utc=d["timestamp_utc"],
        )
        (tdir / "summary.json").write_text(json.dumps(ev.to_dict(), indent=2), encoding="utf-8")
        evals.append(ev)
    return evals
