"""Official NIST SP 800-22r1a (STS 2.1.2) and Dieharder 3.31.1 builders and runners."""
from __future__ import annotations

import hashlib
import math
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from .config import (
    DIEHARDER_ARCHIVE_NAME,
    DIEHARDER_FAST_TEST_IDS,
    DIEHARDER_GOOD_TEST_IDS,
    DIEHARDER_OFFICIAL_URLS,
    DIEHARDER_PREFIX,
    DIEHARDER_RELIABILITY,
    DIEHARDER_SHA256,
    DIEHARDER_SRC_DIR,
    DIEHARDER_VERSION,
    DOWNLOADS_DIR,
    STS_ARCHIVE_NAME,
    STS_DIR,
    STS_OFFICIAL_URL,
    STS_SHA256,
    STS_TESTS,
    STS_VERSION,
    SUITES_DIR,
)

SEVERE_BINOMIAL_ALPHA = 1e-6

STS_ROW_RE = re.compile(
    r"^\s*(?:\d+\s+){10}(?P<unif>----|[\d.]+)\s*(?P<uflag>\*)?\s*"
    r"(?:(?P<passed>\d+)/(?P<total>\d+)|------)\s*(?P<pflag>\*)?\s*(?P<name>[A-Za-z]+)\s*$"
)

DIEHARDER_ROW_RE = re.compile(
    r"^\s*(?P<test>[A-Za-z0-9_]+)\|\s*(?P<ntup>-?\d+)\|\s*(?P<tsamples>\d+)\|"
    r"\s*(?P<psamples>\d+)\|\s*(?P<pvalue>[\d.eE+-]+)\|\s*(?P<assessment>PASSED|WEAK|FAILED)\s*$"
)


class SuiteError(RuntimeError):
    """Raised when downloading, compiling, or running an official test suite fails."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download_verified(urls: Iterable[str], dest: Path, expected_sha256: str, label: str) -> Path:
    """Download an official release archive and verify its SHA-256 digest."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file():
        actual = sha256_file(dest)
        if actual == expected_sha256:
            return dest
        dest.unlink()

    last_err: Exception | None = None
    for url in urls:
        tmp = dest.with_suffix(dest.suffix + ".part")
        try:
            print(f"[setup] Downloading official {label} from {url} ...", flush=True)
            req = urllib.request.Request(url, headers={"User-Agent": "rng-eval/1.0"})
            with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as out:
                shutil.copyfileobj(resp, out)
            actual = sha256_file(tmp)
            if actual != expected_sha256:
                tmp.unlink(missing_ok=True)
                raise SuiteError(
                    f"SHA-256 mismatch for {label} ({url}): got {actual}, expected {expected_sha256}"
                )
            tmp.replace(dest)
            print(f"[setup] Verified {label} SHA-256: {actual}", flush=True)
            return dest
        except Exception as exc:
            tmp.unlink(missing_ok=True)
            last_err = exc
            print(f"[setup] Download attempt failed ({url}): {exc}", flush=True)

    raise SuiteError(f"Failed to download official {label}: {last_err}")


# ---------------------------------------------------------------------------
# Official NIST SP 800-22r1a (STS 2.1.2)
# ---------------------------------------------------------------------------

def ensure_nist_sts(force_rebuild: bool = False) -> Path:
    """Ensure official NIST STS 2.1.2 is downloaded, verified, and compiled."""
    assess_bin = STS_DIR / "assess"
    if not force_rebuild and assess_bin.is_file() and (STS_DIR / "templates").is_dir():
        return STS_DIR

    archive = download_verified(
        [STS_OFFICIAL_URL],
        DOWNLOADS_DIR / STS_ARCHIVE_NAME,
        STS_SHA256,
        f"NIST SP 800-22r1a STS {STS_VERSION}",
    )

    if STS_DIR.exists():
        shutil.rmtree(STS_DIR)
    SUITES_DIR.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="sts_extract_") as tmp:
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(tmp)
        tmp_path = Path(tmp)
        assess_candidates = list(tmp_path.rglob("src/assess.c"))
        if not assess_candidates:
            raise SuiteError(f"Official STS archive {archive} did not contain src/assess.c")
        extracted_root = assess_candidates[0].parent.parent
        shutil.copytree(extracted_root, STS_DIR)

    (STS_DIR / "obj").mkdir(exist_ok=True)
    for test in STS_TESTS:
        (STS_DIR / "experiments" / "AlgorithmTesting" / test).mkdir(parents=True, exist_ok=True)

    print(f"[setup] Compiling official NIST STS {STS_VERSION} ...", flush=True)
    proc = subprocess.run(
        ["make", f"-j{os.cpu_count() or 2}"],
        cwd=STS_DIR,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or not assess_bin.is_file():
        raise SuiteError(f"NIST STS build failed:\n{proc.stderr[-3000:]}\n{proc.stdout[-1000:]}")
    print(f"[setup] Official NIST STS {STS_VERSION} ready at {assess_bin}", flush=True)
    return STS_DIR


def _low_tail_binomial(passed: int, total: int, p: float = 0.99) -> float:
    """P(Binomial(total, p) <= passed)."""
    def term(k: int) -> float:
        return math.exp(
            math.lgamma(total + 1)
            - math.lgamma(k + 1)
            - math.lgamma(total - k + 1)
            + k * math.log(p)
            + (total - k) * math.log(1.0 - p)
        )

    return sum(term(k) for k in range(passed + 1))


def parse_sts_report(report_text: str) -> list[dict]:
    """Parse NIST STS 2.1.2 finalAnalysisReport.txt into structured rows (expect 188 rows)."""
    rows: list[dict] = []
    seen: dict[str, int] = {}
    for line in report_text.splitlines():
        m = STS_ROW_RE.match(line)
        if not m:
            continue
        name = m.group("name")
        seen[name] = seen.get(name, 0) + 1
        passed = int(m.group("passed")) if m.group("passed") else None
        total = int(m.group("total")) if m.group("total") else 0
        unif = None if m.group("unif") == "----" else float(m.group("unif"))
        uflag = bool(m.group("uflag"))
        pflag = bool(m.group("pflag"))
        flagged = uflag or pflag
        severe = uflag or (total > 0 and passed is not None and _low_tail_binomial(passed, total) < SEVERE_BINOMIAL_ALPHA)
        rows.append(
            {
                "id": f"{name}#{seen[name]}",
                "test": name,
                "passed": passed,
                "total": total,
                "uniformity_p": unif,
                "uniformity_flagged": uflag,
                "proportion_flagged": pflag,
                "flagged": flagged,
                "severe": severe,
            }
        )
    missing = set(STS_TESTS) - set(seen)
    if missing or len(rows) != 188:
        raise SuiteError(
            f"Unexpected NIST STS report: parsed {len(rows)} rows (expected 188), missing={sorted(missing)}"
        )
    return rows


def summarize_sts_categories(rows: list[dict]) -> list[dict]:
    """Aggregate 188 STS statistics into the 15 NIST SP 800-22r1a test categories."""
    summary = []
    for test in STS_TESTS:
        group = [r for r in rows if r["test"] == test]
        rated = [r for r in group if r["total"] > 0 and r["passed"] is not None]
        worst = min(rated, key=lambda r: r["passed"] / r["total"], default=None)
        unifs = [r["uniformity_p"] for r in group if r["uniformity_p"] is not None]
        summary.append(
            {
                "test": test,
                "subtests": len(group),
                "flagged": sum(1 for r in group if r["flagged"]),
                "severe": sum(1 for r in group if r["severe"]),
                "worst_pass_rate": f"{worst['passed']}/{worst['total']}" if worst else "N/A",
                "min_uniformity_p": min(unifs) if unifs else None,
            }
        )
    return summary


def _prepare_sts_workdir(sts_root: Path, work: Path) -> Path:
    """Create an isolated lightweight execution directory referencing the compiled STS binary."""
    run_dir = work / "sts_run"
    run_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(sts_root / "assess", run_dir / "assess")
    os.symlink(sts_root / "templates", run_dir / "templates")
    for test in STS_TESTS:
        (run_dir / "experiments" / "AlgorithmTesting" / test).mkdir(parents=True, exist_ok=True)
    return run_dir


def run_nist_sts(
    collect_fn: Callable[[int, Path], None],
    out_dir: Path,
    bits: int = 1_000_000,
    streams: int = 100,
    confirm_borderline: bool = True,
    can_resample: bool = True,
    sts_root: Path | None = None,
) -> dict:
    """Execute official NIST SP 800-22r1a (STS 2.1.2) on bytes produced by collect_fn."""
    if bits < 1_000_000 or bits % 8 != 0:
        raise SuiteError("--sts-bits must be a multiple of 8 and at least 1,000,000")
    if streams < 55:
        raise SuiteError("--sts-streams must be at least 55 for chi-square uniformity check")

    sts_root = sts_root or ensure_nist_sts()
    out_dir.mkdir(parents=True, exist_ok=True)
    nbytes = (bits // 8) * streams

    runs: list[list[dict]] = []
    run_timings: list[dict] = []

    with tempfile.TemporaryDirectory(prefix="rng_sts_") as tmp:
        work = Path(tmp)
        run_dir = _prepare_sts_workdir(sts_root, work)
        report_path = run_dir / "experiments" / "AlgorithmTesting" / "finalAnalysisReport.txt"

        def one_run(run_idx: int) -> list[dict]:
            input_bin = run_dir / "input.bin"
            if input_bin.exists():
                input_bin.unlink()
            if report_path.exists():
                report_path.unlink()

            t0 = time.perf_counter()
            print(
                f"  [NIST STS] Run {run_idx}: collecting {nbytes:,} bytes ({bits:,} bits x {streams} streams)...",
                flush=True,
            )
            collect_fn(nbytes, input_bin)
            collect_s = time.perf_counter() - t0
            actual_size = input_bin.stat().st_size
            if actual_size < nbytes:
                raise SuiteError(f"Collected only {actual_size:,} bytes (needed {nbytes:,})")

            t1 = time.perf_counter()
            print(f"  [NIST STS] Run {run_idx}: running official assess {STS_VERSION}...", flush=True)
            answers = f"0\ninput.bin\n1\n0\n{streams}\n1\n"
            proc = subprocess.run(
                [str(run_dir / "assess"), str(bits)],
                cwd=run_dir,
                input=answers,
                capture_output=True,
                text=True,
                errors="replace",
            )
            eval_s = time.perf_counter() - t1

            if proc.returncode not in (0, 1) or "Testing Complete" not in proc.stdout or not report_path.exists():
                raise SuiteError(
                    f"NIST assess failed (rc={proc.returncode}):\n{proc.stdout[-2000:]}\n{proc.stderr[-1000:]}"
                )

            report_text = report_path.read_text(errors="replace")
            (out_dir / f"nist_finalAnalysisReport_run{run_idx}.txt").write_text(report_text)
            rows = parse_sts_report(report_text)
            runs.append(rows)
            run_timings.append(
                {
                    "run": run_idx,
                    "collect_seconds": round(collect_s, 3),
                    "eval_seconds": round(eval_s, 3),
                    "bytes_collected": nbytes,
                    "throughput_mbps": round((nbytes / 1e6) / max(collect_s, 1e-6), 3),
                }
            )
            return rows

        first = one_run(1)
        flagged_1 = {r["id"] for r in first if r["flagged"]}
        severe = [r["id"] for r in first if r["severe"]]
        repeated: list[str] = []

        if flagged_1 and not severe and confirm_borderline and can_resample:
            print(
                f"  [NIST STS] {len(flagged_1)} borderline flag(s) on run 1; confirming on fresh capture...",
                flush=True,
            )
            second = one_run(2)
            severe = [r["id"] for r in second if r["severe"]]
            repeated = sorted(flagged_1 & {r["id"] for r in second if r["flagged"]})

    if severe or repeated:
        verdict = "FAIL"
    elif flagged_1 and len(runs) == 1:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "PASS"

    final_rows = runs[-1]
    return {
        "suite": f"NIST SP 800-22r1a (STS {STS_VERSION})",
        "official_url": STS_OFFICIAL_URL,
        "archive_sha256": STS_SHA256,
        "bits": bits,
        "streams": streams,
        "bytes_per_run": nbytes,
        "verdict": verdict,
        "total_statistics": len(final_rows),
        "flagged_run1": sorted(flagged_1),
        "flagged_final": [r["id"] for r in final_rows if r["flagged"]],
        "severe": severe,
        "repeated": repeated,
        "categories": summarize_sts_categories(final_rows),
        "timings": run_timings,
        "runs": runs,
    }


# ---------------------------------------------------------------------------
# Official Dieharder 3.31.1
# ---------------------------------------------------------------------------

def ensure_dieharder(force_rebuild: bool = False) -> Path:
    """Ensure official Dieharder 3.31.1 is downloaded, verified, and compiled."""
    dh_bin = DIEHARDER_PREFIX / "bin" / "dieharder"
    if not force_rebuild and dh_bin.is_file():
        return dh_bin

    archive = download_verified(
        DIEHARDER_OFFICIAL_URLS,
        DOWNLOADS_DIR / DIEHARDER_ARCHIVE_NAME,
        DIEHARDER_SHA256,
        f"Dieharder {DIEHARDER_VERSION}",
    )

    if DIEHARDER_SRC_DIR.exists():
        shutil.rmtree(DIEHARDER_SRC_DIR)
    if DIEHARDER_PREFIX.exists():
        shutil.rmtree(DIEHARDER_PREFIX)
    DIEHARDER_SRC_DIR.mkdir(parents=True, exist_ok=True)

    with tarfile.open(archive, "r:gz") as tf:
        tf.extractall(DIEHARDER_SRC_DIR)

    src_root = next(DIEHARDER_SRC_DIR.glob("dieharder-*"))
    print(f"[setup] Configuring & compiling official Dieharder {DIEHARDER_VERSION} ...", flush=True)
    env = os.environ.copy()
    # GCC 10+ defaults to -fno-common; Dieharder 3.31.1 requires -fcommon
    env["CFLAGS"] = (env.get("CFLAGS", "") + " -O2 -fcommon").strip()

    cfg = subprocess.run(
        ["./configure", f"--prefix={DIEHARDER_PREFIX}"],
        cwd=src_root,
        env=env,
        capture_output=True,
        text=True,
    )
    if cfg.returncode != 0:
        raise SuiteError(f"Dieharder configure failed:\n{cfg.stderr[-3000:]}")

    build = subprocess.run(
        ["make", f"-j{os.cpu_count() or 2}"],
        cwd=src_root,
        env=env,
        capture_output=True,
        text=True,
    )
    if build.returncode != 0:
        raise SuiteError(f"Dieharder build failed:\n{build.stderr[-3000:]}")

    inst = subprocess.run(
        ["make", "install"],
        cwd=src_root,
        env=env,
        capture_output=True,
        text=True,
    )
    if inst.returncode != 0 or not dh_bin.is_file():
        raise SuiteError(f"Dieharder install failed:\n{inst.stderr[-3000:]}")

    print(f"[setup] Official Dieharder {DIEHARDER_VERSION} ready at {dh_bin}", flush=True)
    return dh_bin


def parse_dieharder_output(raw_text: str) -> list[dict]:
    """Parse Dieharder pipe-delimited output table rows."""
    rows: list[dict] = []
    for line in raw_text.splitlines():
        m = DIEHARDER_ROW_RE.match(line)
        if not m:
            continue
        name = m.group("test")
        rows.append(
            {
                "test": name,
                "ntup": int(m.group("ntup")),
                "tsamples": int(m.group("tsamples")),
                "psamples": int(m.group("psamples")),
                "p_value": float(m.group("pvalue")),
                "assessment": m.group("assessment"),
                "reliability": DIEHARDER_RELIABILITY.get(name, "Good"),
            }
        )
    return rows


@dataclass
class DieharderConfig:
    mode: str = "fast"  # "full" (-a), "standard" (all Good tests), "fast" (12 representative tests), "custom"
    test_ids: list[int] = field(default_factory=list)
    psamples: int | None = None
    tsamples: int | None = None
    resolve_ambiguity: bool = False  # -Y 1
    file_path: Path | None = None    # If provided, use -g 201 -f <file>; otherwise live stream -g 200


def run_dieharder(
    stream_cmd: list[str] | None,
    out_dir: Path,
    config: DieharderConfig,
    dh_bin: Path | None = None,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> dict:
    """Execute official Dieharder 3.31.1 via live stdin stream (-g 200) or raw file (-g 201)."""
    dh_bin = dh_bin or ensure_dieharder()
    out_dir.mkdir(parents=True, exist_ok=True)

    if config.file_path is None and not stream_cmd:
        raise SuiteError("Dieharder requires either a live stream command (-g 200) or a file (-g 201)")

    common_flags: list[str] = []
    if config.file_path is not None:
        common_flags.extend(["-g", "201", "-f", str(config.file_path)])
        input_mode = f"file:{config.file_path}"
    else:
        common_flags.extend(["-g", "200"])
        input_mode = "stdin_raw_stream (-g 200)"

    if config.psamples is not None:
        common_flags.extend(["-p", str(config.psamples)])
    if config.tsamples is not None:
        common_flags.extend(["-t", str(config.tsamples)])
    if config.resolve_ambiguity:
        common_flags.extend(["-Y", "1"])

    if config.mode == "full":
        invocations: list[tuple[str, list[str]]] = [("all (-a)", [str(dh_bin), *common_flags, "-a"])]
    else:
        if config.mode == "standard":
            tids = list(DIEHARDER_GOOD_TEST_IDS)
        elif config.mode == "fast":
            tids = list(DIEHARDER_FAST_TEST_IDS)
        elif config.mode == "custom":
            if not config.test_ids:
                raise SuiteError("Custom Dieharder mode requires --dieharder-tests")
            tids = list(config.test_ids)
        else:
            raise SuiteError(f"Unknown Dieharder mode: {config.mode}")
        invocations = [(f"test -d {tid}", [str(dh_bin), *common_flags, "-d", str(tid)]) for tid in tids]

    raw_outputs: list[str] = []
    all_rows: list[dict] = []
    t0 = time.perf_counter()

    def _run_one(label: str, cmd: list[str]) -> str:
        if config.file_path is not None:
            proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
            if proc.returncode != 0 and not parse_dieharder_output(proc.stdout):
                raise SuiteError(f"Dieharder {label} failed (rc={proc.returncode}): {proc.stderr[-1000:]}")
            return proc.stdout

        assert stream_cmd is not None
        src_proc = subprocess.Popen(
            stream_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=cwd,
            env=env,
        )
        dh_proc = subprocess.Popen(
            cmd,
            stdin=src_proc.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
        )
        assert src_proc.stdout is not None
        src_proc.stdout.close()  # Allow src_proc to receive SIGPIPE when dieharder closes stdin
        try:
            out, err = dh_proc.communicate()
        finally:
            if src_proc.poll() is None:
                src_proc.terminate()
                try:
                    src_proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    src_proc.kill()
                    src_proc.wait()

        if dh_proc.returncode != 0 and not parse_dieharder_output(out):
            raise SuiteError(f"Dieharder {label} failed (rc={dh_proc.returncode}): {err[-1000:]}")
        return out

    total_inv = len(invocations)
    for idx, (label, cmd) in enumerate(invocations, 1):
        print(f"  [Dieharder] ({idx}/{total_inv}) running {label} ({input_mode})...", flush=True)
        out_text = _run_one(label, cmd)
        raw_outputs.append(out_text)
        rows = parse_dieharder_output(out_text)
        all_rows.extend(rows)

    elapsed = time.perf_counter() - t0
    combined_raw = "\n".join(raw_outputs)
    (out_dir / "dieharder_report.txt").write_text(combined_raw)

    if not all_rows:
        raise SuiteError("Dieharder produced 0 parsed test rows")

    good_rows = [r for r in all_rows if r["reliability"] == "Good"]
    suspect_rows = [r for r in all_rows if r["reliability"] == "Suspect"]
    dnu_rows = [r for r in all_rows if r["reliability"] == "Do Not Use"]

    good_failed = [r for r in good_rows if r["assessment"] == "FAILED"]
    good_weak = [r for r in good_rows if r["assessment"] == "WEAK"]
    good_passed = [r for r in good_rows if r["assessment"] == "PASSED"]

    # Verdict based on Good-reliability tests.
    # Under H0 (uniform p-values), P(WEAK) = 0.01 per subtest; a few WEAK results
    # across dozens of subtests are normal, whereas any FAILED (p < 1e-6 or > 1-1e-6)
    # or an excessive fraction of WEAK results indicates a real defect.
    if good_failed:
        verdict = "FAIL"
    elif good_rows and (len(good_weak) >= max(3, int(0.15 * len(good_rows)))):
        verdict = "WEAK"
    else:
        verdict = "PASS"

    return {
        "suite": f"Dieharder {DIEHARDER_VERSION}",
        "official_url": DIEHARDER_OFFICIAL_URLS[0],
        "archive_sha256": DIEHARDER_SHA256,
        "mode": config.mode,
        "input_mode": input_mode,
        "psamples": config.psamples,
        "tsamples": config.tsamples,
        "resolve_ambiguity": config.resolve_ambiguity,
        "elapsed_seconds": round(elapsed, 3),
        "verdict": verdict,
        "total_subtests": len(all_rows),
        "good_counts": {
            "total": len(good_rows),
            "passed": len(good_passed),
            "weak": len(good_weak),
            "failed": len(good_failed),
        },
        "suspect_counts": {
            "total": len(suspect_rows),
            "passed": sum(1 for r in suspect_rows if r["assessment"] == "PASSED"),
            "weak": sum(1 for r in suspect_rows if r["assessment"] == "WEAK"),
            "failed": sum(1 for r in suspect_rows if r["assessment"] == "FAILED"),
        },
        "do_not_use_counts": {
            "total": len(dnu_rows),
            "passed": sum(1 for r in dnu_rows if r["assessment"] == "PASSED"),
            "weak": sum(1 for r in dnu_rows if r["assessment"] == "WEAK"),
            "failed": sum(1 for r in dnu_rows if r["assessment"] == "FAILED"),
        },
        "failed_good_tests": [
            f"{r['test']}(ntup={r['ntup']},p={r['p_value']:.6g})" for r in good_failed
        ],
        "weak_good_tests": [
            f"{r['test']}(ntup={r['ntup']},p={r['p_value']:.6g})" for r in good_weak
        ],
        "rows": all_rows,
    }
