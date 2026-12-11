"""Official NIST SP 800-22r1a Statistical Test Suite (STS 2.1.2) manager, runner, and parser.

Downloads (if missing), SHA-256 verifies, compiles, executes, and parses the official
`assess` binary published by NIST CSRC without modifying any statistical test algorithm.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .config import (
    DOWNLOADS_DIR,
    STS_ARCHIVE_NAME,
    STS_DIR,
    STS_OFFICIAL_URL,
    STS_SHA256,
    STS_TESTS,
    STS_VERSION,
)

SEVERE_BINOMIAL_TAIL = 1e-6
SEVERE_UNIFORMITY_P = 1e-6  # NIST prints 6 decimals (0.000000); 1e-6..1e-4 confirms on Run 2

# Matches every statistical result row in NIST STS 2.1.2 finalAnalysisReport.txt:
#  C1  C2  C3  C4  C5  C6  C7  C8  C9 C10  P-VALUE  PROPORTION  STATISTICAL TEST
STS_ROW_RE = re.compile(
    r"^\s*(?P<bins>(?:\d+\s+){10})(?P<unif>----|[\d.]+)\s*(?P<uflag>\*)?\s*"
    r"(?:(?P<passed>\d+)/(?P<total>\d+)|------)\s*(?P<pflag>\*)?\s*(?P<name>[A-Za-z]+)\s*$"
)

STS_MIN_PASS_STANDARD_RE = re.compile(
    r"approximately\s*=\s*(?P<val>[\d.]+)\s+for a sample size\s*=\s*(?P<n>\d+)\s+binary sequences\."
)
STS_MIN_PASS_RE_RE = re.compile(
    r"approximately\s*=\s*(?P<val>[\d.]+)\s+for a sample size\s*=\s*(?P<n>\d+)\s+binary sequences\s*\n\s*for the random excursion"
)


class STSError(RuntimeError):
    """Raised when downloading, building, running, or parsing official NIST STS fails."""


@dataclass
class STSRow:
    id: str
    test: str
    bins: list[int]
    uniformity_p: float | None
    uniformity_flagged: bool
    passed: int | None
    total: int
    proportion_flagged: bool
    flagged: bool
    severe: bool


@dataclass
class STSCategorySummary:
    test: str
    subtests: int
    evaluated: int
    flagged: int
    severe: int
    uniformity_flagged: int
    proportion_flagged: int
    worst_passed: int | None
    worst_total: int
    worst_pass_rate: float | None
    min_uniformity_p: float | None


@dataclass
class STSRunResult:
    run_number: int
    bits_per_stream: int
    streams: int
    total_bytes: int
    rows: list[STSRow]
    categories: list[STSCategorySummary]
    flagged_ids: list[str]
    severe_ids: list[str]
    report_path: str | None = None
    sts_min_pass_standard: float | None = None
    sts_min_pass_random_excursion: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_number": self.run_number,
            "bits_per_stream": self.bits_per_stream,
            "streams": self.streams,
            "total_bytes": self.total_bytes,
            "flagged_count": len(self.flagged_ids),
            "severe_count": len(self.severe_ids),
            "flagged_ids": self.flagged_ids,
            "severe_ids": self.severe_ids,
            "sts_min_pass_standard": self.sts_min_pass_standard,
            "sts_min_pass_random_excursion": self.sts_min_pass_random_excursion,
            "report_path": self.report_path,
            "categories": [asdict(c) for c in self.categories],
            "rows": [asdict(r) for r in self.rows],
        }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _find_sts_source_root(extracted_dir: Path) -> Path:
    if (extracted_dir / "src" / "assess.c").is_file():
        return extracted_dir
    for candidate in extracted_dir.rglob("assess.c"):
        if candidate.parent.name == "src":
            return candidate.parent.parent
    raise STSError(f"Could not find official NIST STS src/assess.c inside {extracted_dir}")


def _build_sts_binary(sts_root: Path) -> Path:
    """Compile official NIST STS 2.1.2 `assess` binary via its own makefile."""
    assess_bin = sts_root / "assess"
    if assess_bin.is_file() and os.access(assess_bin, os.X_OK):
        return assess_bin

    (sts_root / "obj").mkdir(parents=True, exist_ok=True)
    for test in STS_TESTS:
        (sts_root / "experiments" / "AlgorithmTesting" / test).mkdir(parents=True, exist_ok=True)

    # First try unmodified `make`; if modern GCC rejects legacy tentative defs, retry with -fcommon.
    res = subprocess.run(["make"], cwd=sts_root, capture_output=True, text=True)
    if res.returncode != 0 or not assess_bin.is_file():
        res2 = subprocess.run(
            ["make", "clean"], cwd=sts_root, capture_output=True, text=True
        )
        _ = res2
        res = subprocess.run(
            ["make", "CC=gcc -fcommon"], cwd=sts_root, capture_output=True, text=True
        )
        if res.returncode != 0 or not assess_bin.is_file():
            raise STSError(
                f"Failed to compile official NIST STS 2.1.2 in {sts_root}:\n"
                f"STDOUT:\n{res.stdout[-2000:]}\nSTDERR:\n{res.stderr[-2000:]}"
            )
    return assess_bin


def ensure_sts_suite(sts_dir: Path | None = None, progress_cb=None) -> Path:
    """Ensure the official NIST SP 800-22r1a (STS 2.1.2) suite is present, verified, and built.

    Returns the root directory containing `assess`, `src/assess.c`, and `templates/`.
    """
    if sts_dir is not None:
        root = _find_sts_source_root(Path(sts_dir).expanduser().resolve())
        _build_sts_binary(root)
        return root

    if (
        (STS_DIR / "src" / "assess.c").is_file()
        and (STS_DIR / "templates").is_dir()
        and (STS_DIR / "assess").is_file()
        and os.access(STS_DIR / "assess", os.X_OK)
    ):
        # Verify cached archive hash if archive is present
        archive = DOWNLOADS_DIR / STS_ARCHIVE_NAME
        if archive.is_file():
            digest = sha256_file(archive)
            if digest != STS_SHA256:
                raise STSError(
                    f"Cached {archive} SHA-256 mismatch: got {digest}, expected {STS_SHA256}"
                )
        return STS_DIR

    DOWNLOADS_DIR.mkdir(parents=True, exist_ok=True)
    archive = DOWNLOADS_DIR / STS_ARCHIVE_NAME
    if not archive.is_file():
        if progress_cb:
            progress_cb(f"Downloading official NIST STS {STS_VERSION} from {STS_OFFICIAL_URL}...")
        tmp_dl = archive.with_suffix(".zip.part")
        req = urllib.request.Request(STS_OFFICIAL_URL, headers={"User-Agent": "rng-eval/1.0"})
        with urllib.request.urlopen(req, timeout=120) as resp, tmp_dl.open("wb") as out:
            shutil.copyfileobj(resp, out)
        tmp_dl.replace(archive)

    digest = sha256_file(archive)
    if digest != STS_SHA256:
        raise STSError(
            f"Official NIST STS archive SHA-256 mismatch for {archive}!\n"
            f"  got:      {digest}\n"
            f"  expected: {STS_SHA256}"
        )

    if progress_cb:
        progress_cb(f"Extracting and compiling official NIST STS {STS_VERSION} into {STS_DIR}...")

    with tempfile.TemporaryDirectory(prefix="sts_extract_") as tmp:
        tmp_path = Path(tmp)
        with zipfile.ZipFile(archive, "r") as zf:
            zf.extractall(tmp_path)
        src_root = _find_sts_source_root(tmp_path)
        if STS_DIR.exists():
            shutil.rmtree(STS_DIR)
        STS_DIR.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src_root, STS_DIR)

    _build_sts_binary(STS_DIR)
    return STS_DIR


def binomial_low_tail(passed: int, total: int, p: float = 0.99) -> float:
    """Exact P(Binomial(total, p) <= passed) in log space."""
    if total <= 0:
        return 1.0
    if passed >= total:
        return 1.0
    if passed < 0:
        return 0.0
    log_p = math.log(p)
    log_q = math.log(1.0 - p)
    lg_n = math.lgamma(total + 1)
    acc = 0.0
    for k in range(passed + 1):
        acc += math.exp(
            lg_n
            - math.lgamma(k + 1)
            - math.lgamma(total - k + 1)
            + k * log_p
            + (total - k) * log_q
        )
    return min(1.0, acc)


def run_sts_assess(
    sts_root: Path,
    data_path: Path,
    bits: int,
    streams: int,
    timeout: int | None = None,
) -> str:
    """Run the official NIST STS 2.1.2 `assess` executable on raw binary `data_path`.

    Executes in an isolated temporary directory so parallel or repeated runs never collide.
    Returns the verbatim contents of `experiments/AlgorithmTesting/finalAnalysisReport.txt`.
    """
    if bits < 1_000_000 or bits % 8 != 0:
        raise STSError(
            f"NIST SP 800-22r1a requires bits >= 1,000,000 and divisible by 8 (got {bits})"
        )
    if streams < 55:
        raise STSError(
            f"NIST SP 800-22r1a requires at least 55 streams for uniformity testing (got {streams})"
        )

    expected_bytes = (bits // 8) * streams
    actual_bytes = data_path.stat().st_size
    if actual_bytes < expected_bytes:
        raise STSError(
            f"Input file {data_path} has {actual_bytes:,} bytes, need at least {expected_bytes:,}"
        )

    assess_bin = sts_root / "assess"
    if not assess_bin.is_file():
        raise STSError(f"Official NIST STS binary missing at {assess_bin}")

    with tempfile.TemporaryDirectory(prefix="nist_sts_run_") as tmp:
        work = Path(tmp)
        os.symlink(assess_bin, work / "assess")
        os.symlink(sts_root / "templates", work / "templates")
        if (sts_root / "data").is_dir():
            os.symlink(sts_root / "data", work / "data")
        for test in STS_TESTS:
            (work / "experiments" / "AlgorithmTesting" / test).mkdir(parents=True, exist_ok=True)
        os.symlink(data_path.resolve(), work / "input.bin")

        # Official NIST STS interactive menu responses:
        #   0          -> Input File
        #   input.bin  -> User Prescribed Input File
        #   1          -> Apply all 15 statistical tests
        #   0          -> Do not adjust default test parameters
        #   {streams}  -> Number of bitstreams
        #   1          -> Input file format: Binary (0=ASCII, 1=Binary)
        answers = f"0\ninput.bin\n1\n0\n{streams}\n1\n"
        proc = subprocess.run(
            [str(work / "assess"), str(bits)],
            cwd=work,
            input=answers,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )

        report_file = work / "experiments" / "AlgorithmTesting" / "finalAnalysisReport.txt"
        # Note: official NIST STS 2.1.2 assess.c exits with status 1 on normal completion!
        if proc.returncode not in (0, 1) or "Testing Complete" not in proc.stdout or not report_file.is_file():
            raise STSError(
                f"Official NIST STS `assess` failed (exit={proc.returncode}):\n"
                f"STDOUT (tail):\n{proc.stdout[-2000:]}\n"
                f"STDERR (tail):\n{proc.stderr[-1000:]}"
            )
        return report_file.read_text(encoding="utf-8", errors="replace")


def parse_sts_report(
    report_text: str,
    run_number: int,
    bits: int,
    streams: int,
    report_path: Path | None = None,
) -> STSRunResult:
    """Parse official NIST STS 2.1.2 `finalAnalysisReport.txt` into structured results."""
    rows: list[STSRow] = []
    seen: dict[str, int] = {}

    for line in report_text.splitlines():
        m = STS_ROW_RE.match(line)
        if not m:
            continue
        name = m.group("name")
        seen[name] = seen.get(name, 0) + 1
        bins = [int(x) for x in m.group("bins").split()]
        unif = None if m.group("unif") == "----" else float(m.group("unif"))
        uflag = bool(m.group("uflag"))
        passed = int(m.group("passed")) if m.group("passed") is not None else None
        total = int(m.group("total")) if m.group("total") is not None else 0
        pflag = bool(m.group("pflag"))
        flagged = uflag or pflag
        severe = (unif is not None and unif < SEVERE_UNIFORMITY_P) or (
            total > 0 and passed is not None and binomial_low_tail(passed, total) < SEVERE_BINOMIAL_TAIL
        )
        rows.append(
            STSRow(
                id=f"{name}#{seen[name]}",
                test=name,
                bins=bins,
                uniformity_p=unif,
                uniformity_flagged=uflag,
                passed=passed,
                total=total,
                proportion_flagged=pflag,
                flagged=flagged,
                severe=severe,
            )
        )

    missing = sorted(set(STS_TESTS) - set(seen))
    if missing or len(rows) != 188:
        raise STSError(
            f"Unexpected NIST STS report structure: parsed {len(rows)} rows (expected 188), "
            f"missing categories={missing}"
        )

    categories: list[STSCategorySummary] = []
    for test in STS_TESTS:
        group = [r for r in rows if r.test == test]
        rated = [r for r in group if r.total > 0 and r.passed is not None]
        worst = min(rated, key=lambda r: r.passed / r.total) if rated else None
        unifs = [r.uniformity_p for r in group if r.uniformity_p is not None]
        categories.append(
            STSCategorySummary(
                test=test,
                subtests=len(group),
                evaluated=len(rated),
                flagged=sum(1 for r in group if r.flagged),
                severe=sum(1 for r in group if r.severe),
                uniformity_flagged=sum(1 for r in group if r.uniformity_flagged),
                proportion_flagged=sum(1 for r in group if r.proportion_flagged),
                worst_passed=worst.passed if worst else None,
                worst_total=worst.total if worst else 0,
                worst_pass_rate=(worst.passed / worst.total) if worst else None,
                min_uniformity_p=min(unifs) if unifs else None,
            )
        )

    min_std = None
    m_std = STS_MIN_PASS_STANDARD_RE.search(report_text)
    if m_std:
        min_std = float(m_std.group("val"))

    min_re = None
    m_re = STS_MIN_PASS_RE_RE.search(report_text)
    if m_re:
        min_re = float(m_re.group("val"))

    return STSRunResult(
        run_number=run_number,
        bits_per_stream=bits,
        streams=streams,
        total_bytes=(bits // 8) * streams,
        rows=rows,
        categories=categories,
        flagged_ids=[r.id for r in rows if r.flagged],
        severe_ids=[r.id for r in rows if r.severe],
        report_path=str(report_path) if report_path else None,
        sts_min_pass_standard=min_std,
        sts_min_pass_random_excursion=min_re,
    )
