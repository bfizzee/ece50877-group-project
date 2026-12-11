"""Evaluation runner: collects raw bytes from actual libraries and evaluates them
with the official NIST SP 800-22r1a Statistical Test Suite (STS 2.1.2).
"""
from __future__ import annotations

import json
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import STS_OFFICIAL_URL, STS_SHA256, STS_VERSION
from .sts_suite import STSRunResult, ensure_sts_suite, parse_sts_report, run_sts_assess
from .targets import (
    TargetSpec,
    collect_custom_source,
    collect_target_bytes,
    ensure_target,
    resolve_target,
)


@dataclass
class TargetEvaluation:
    target_id: str
    display_name: str
    library: str
    installed_version: str | None
    api_called: str
    cve: str | None
    rng_notes: str
    verdict: str  # "PASS" | "FAIL" | "INCONCLUSIVE"
    exit_code: int  # 0=PASS, 1=FAIL, 2=INCONCLUSIVE
    bits_per_stream: int
    streams: int
    bytes_per_run: int
    pycrypto_mode: str | None
    collect_seconds: float
    sts_seconds: float
    total_seconds: float
    severe_ids: list[str]
    repeated_ids: list[str]
    runs: list[STSRunResult]
    out_dir: str
    timestamp_utc: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "display_name": self.display_name,
            "library": self.library,
            "installed_version": self.installed_version,
            "api_called": self.api_called,
            "cve": self.cve,
            "rng_notes": self.rng_notes,
            "verdict": self.verdict,
            "exit_code": self.exit_code,
            "bits_per_stream": self.bits_per_stream,
            "streams": self.streams,
            "bytes_per_run": self.bytes_per_run,
            "pycrypto_mode": self.pycrypto_mode,
            "collect_seconds": round(self.collect_seconds, 3),
            "sts_seconds": round(self.sts_seconds, 3),
            "total_seconds": round(self.total_seconds, 3),
            "severe_ids": self.severe_ids,
            "repeated_ids": self.repeated_ids,
            "out_dir": self.out_dir,
            "timestamp_utc": self.timestamp_utc,
            "nist_suite": {
                "name": "NIST SP 800-22r1a Statistical Test Suite",
                "version": STS_VERSION,
                "official_url": STS_OFFICIAL_URL,
                "archive_sha256": STS_SHA256,
            },
            "runs": [r.to_dict() for r in self.runs],
        }


def evaluate_target(
    target_or_source: str,
    sts_root: Path,
    out_dir: Path,
    bits: int = 1_000_000,
    streams: int = 100,
    workers: int = 8,
    confirm_borderline: bool = True,
    pycrypto_mode: str = "atfork",
    keep_data: bool = False,
    log_fn=print,
) -> TargetEvaluation:
    """Evaluate a single built-in library target or custom source with official NIST STS 2.1.2."""
    spec: TargetSpec | None = resolve_target(target_or_source)
    bytes_per_run = (bits // 8) * streams

    if spec is not None:
        prov = ensure_target(spec, progress_cb=log_fn)
        target_id = spec.id
        display_name = spec.display_name
        library = spec.library
        installed_version = prov.get("installed_version")
        api_called = spec.api_called
        cve = spec.cve
        rng_notes = spec.rng_notes
        is_file_source = False
        effective_pycrypto_mode = pycrypto_mode if spec.id.startswith("pycrypto-") else None
    else:
        target_id = target_or_source.replace(":", "_").replace("/", "_").replace("\\", "_")
        display_name = target_or_source
        library = target_or_source
        installed_version = None
        api_called = target_or_source
        cve = None
        rng_notes = "Custom source evaluated directly."
        is_file_source = target_or_source.startswith("file:")
        effective_pycrypto_mode = None

    target_out = out_dir / target_id
    target_out.mkdir(parents=True, exist_ok=True)

    runs: list[STSRunResult] = []
    total_collect_s = 0.0
    total_sts_s = 0.0
    t_overall = time.monotonic()

    def execute_run(run_number: int) -> STSRunResult:
        nonlocal total_collect_s, total_sts_s
        mode_note = f" [mode={effective_pycrypto_mode}]" if effective_pycrypto_mode else ""
        log_fn(
            f"[{target_id}] Run {run_number}: collecting {bytes_per_run:,} bytes "
            f"({streams} x {bits:,} bits){mode_note}..."
        )
        with tempfile.TemporaryDirectory(prefix=f"rng_data_{target_id}_") as tmp:
            data_path = (
                target_out / f"sample_run{run_number}.bin"
                if keep_data
                else Path(tmp) / f"sample_run{run_number}.bin"
            )
            t0 = time.monotonic()
            if spec is not None:
                collect_target_bytes(
                    spec,
                    data_path,
                    bits=bits,
                    streams=streams,
                    run_number=run_number,
                    workers=workers,
                    pycrypto_mode=pycrypto_mode,
                )
            else:
                collect_custom_source(target_or_source, data_path, bytes_per_run)
            dt_collect = time.monotonic() - t0
            total_collect_s += dt_collect
            mbps = (bytes_per_run / 1e6) / max(dt_collect, 1e-6)
            log_fn(
                f"[{target_id}] Run {run_number}: collected {bytes_per_run:,} bytes in "
                f"{dt_collect:.2f}s ({mbps:.2f} MB/s). Running official NIST STS {STS_VERSION}..."
            )

            t1 = time.monotonic()
            report_text = run_sts_assess(sts_root, data_path, bits=bits, streams=streams)
            dt_sts = time.monotonic() - t1
            total_sts_s += dt_sts

            report_file = target_out / f"finalAnalysisReport_run{run_number}.txt"
            report_file.write_text(report_text, encoding="utf-8")
            parsed = parse_sts_report(
                report_text,
                run_number=run_number,
                bits=bits,
                streams=streams,
                report_path=report_file,
            )
            log_fn(
                f"[{target_id}] Run {run_number}: NIST STS complete in {dt_sts:.2f}s "
                f"(flagged={len(parsed.flagged_ids)}/188, severe={len(parsed.severe_ids)}/188)."
            )
            runs.append(parsed)
            return parsed

    first = execute_run(1)
    first_flagged = set(first.flagged_ids)
    severe_ids = list(first.severe_ids)
    repeated_ids: list[str] = []

    # Across 188 statistics at alpha=0.01, a healthy CSPRNG occasionally produces 1-3
    # mild borderline proportion flags by chance. Confirm on an independent capture.
    if confirm_borderline and first_flagged and not severe_ids and not is_file_source:
        log_fn(
            f"[{target_id}] Run 1 had {len(first_flagged)} borderline flag(s) and 0 severe "
            f"failures; running independent confirmation Run 2..."
        )
        second = execute_run(2)
        severe_ids = list(second.severe_ids)
        repeated_ids = sorted(first_flagged & set(second.flagged_ids))

    if severe_ids or repeated_ids:
        verdict, exit_code = "FAIL", 1
    elif first_flagged and len(runs) == 1:
        verdict, exit_code = "INCONCLUSIVE", 2
    else:
        verdict, exit_code = "PASS", 0

    total_seconds = time.monotonic() - t_overall
    evaluation = TargetEvaluation(
        target_id=target_id,
        display_name=display_name,
        library=library,
        installed_version=installed_version,
        api_called=api_called,
        cve=cve,
        rng_notes=rng_notes,
        verdict=verdict,
        exit_code=exit_code,
        bits_per_stream=bits,
        streams=streams,
        bytes_per_run=bytes_per_run,
        pycrypto_mode=effective_pycrypto_mode,
        collect_seconds=total_collect_s,
        sts_seconds=total_sts_s,
        total_seconds=total_seconds,
        severe_ids=severe_ids,
        repeated_ids=repeated_ids,
        runs=runs,
        out_dir=str(target_out),
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
    )

    (target_out / "summary.json").write_text(
        json.dumps(evaluation.to_dict(), indent=2), encoding="utf-8"
    )
    return evaluation
