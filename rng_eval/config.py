"""Configuration, official suite provenance, and shared paths for rng_eval."""
from __future__ import annotations

import os
from pathlib import Path

CACHE_ROOT = Path(os.environ.get("RNG_EVAL_CACHE", str(Path.home() / ".cache" / "rng_eval")))
DOWNLOADS_DIR = CACHE_ROOT / "downloads"
SUITES_DIR = CACHE_ROOT / "suites"
TARGETS_DIR = CACHE_ROOT / "targets"

# Official NIST SP 800-22r1a Statistical Test Suite (STS 2.1.2)
STS_VERSION = "2.1.2"
STS_ARCHIVE_NAME = "sts-2_1_2.zip"
STS_OFFICIAL_URL = (
    "https://csrc.nist.gov/CSRC/media/Projects/Random-Bit-Generation/documents/sts-2_1_2.zip"
)
STS_SHA256 = "0238d2f1d26e120e3cc748ed2d4c674cdc636de37fc4027c76cc2a394fff9157"
STS_DIR = SUITES_DIR / f"sts-{STS_VERSION}"

# Official Dieharder 3.31.1 (Robert G. Brown, Duke University)
DIEHARDER_VERSION = "3.31.1"
DIEHARDER_ARCHIVE_NAME = "dieharder-3.31.1.tgz"
DIEHARDER_OFFICIAL_URLS = [
    "https://webhome.phy.duke.edu/~rgb/General/dieharder/dieharder-3.31.1.tgz",
    "https://deb.debian.org/debian/pool/main/d/dieharder/dieharder_3.31.1.orig.tar.gz",
]
DIEHARDER_SHA256 = "6cff0ff8394c553549ac7433359ccfc955fb26794260314620dfa5e4cd4b727f"
DIEHARDER_SRC_DIR = SUITES_DIR / "dieharder-src"
DIEHARDER_PREFIX = SUITES_DIR / f"dieharder-{DIEHARDER_VERSION}"

# NIST SP 800-22r1a 15 test categories (producing 188 rows in finalAnalysisReport.txt)
STS_TESTS = [
    "Frequency",
    "BlockFrequency",
    "CumulativeSums",
    "Runs",
    "LongestRun",
    "Rank",
    "FFT",
    "NonOverlappingTemplate",
    "OverlappingTemplate",
    "Universal",
    "ApproximateEntropy",
    "RandomExcursions",
    "RandomExcursionsVariant",
    "Serial",
    "LinearComplexity",
]

# Official Dieharder 3.31.1 reliability classifications from `dieharder -l`
# Tests labeled "Do Not Use" (diehard_sums) or "Suspect" (OPSO/OQSO/DNA) are tracked
# separately so known-broken tests do not produce false FAIL verdicts on healthy CSPRNGs.
DIEHARDER_RELIABILITY = {
    "diehard_birthdays": "Good",
    "diehard_operm5": "Good",
    "diehard_rank_32x32": "Good",
    "diehard_rank_6x8": "Good",
    "diehard_bitstream": "Good",
    "diehard_opso": "Suspect",
    "diehard_oqso": "Suspect",
    "diehard_dna": "Suspect",
    "diehard_count_1s_str": "Good",
    "diehard_count_1s_byt": "Good",
    "diehard_parking_lot": "Good",
    "diehard_2dsphere": "Good",
    "diehard_3dsphere": "Good",
    "diehard_squeeze": "Good",
    "diehard_sums": "Do Not Use",
    "diehard_runs": "Good",
    "diehard_craps": "Good",
    "marsaglia_tsang_gcd": "Good",
    "sts_monobit": "Good",
    "sts_runs": "Good",
    "sts_serial": "Good",
    "rgb_bitdist": "Good",
    "rgb_minimum_distance": "Good",
    "rgb_permutations": "Good",
    "rgb_lagged_sum": "Good",
    "rgb_kstest_test": "Good",
    "dab_bytedistrib": "Good",
    "dab_dct": "Good",
    "dab_filltree": "Good",
    "dab_filltree2": "Good",
    "dab_monobit2": "Good",
}

# Standard Dieharder test IDs with "Good" reliability (excludes Suspect 5,6,7 and Do Not Use 14)
DIEHARDER_GOOD_TEST_IDS = [
    0, 1, 2, 3, 4, 8, 9, 10, 11, 12, 13, 15, 16, 17,
    100, 101, 102,
    200, 201, 202, 203, 204, 205, 206, 207, 208, 209,
]

# Fast / lightweight Dieharder battery: high statistical power, lower byte budget
# Excludes multi-gigabyte tests (like marsaglia_tsang_gcd ~8 GB) so it remains practical
# for slower real-world libraries; use --dieharder-mode standard or full for the entire suite.
DIEHARDER_FAST_TEST_IDS = [
    0,    # Diehard Birthdays (~55 MB at default p=100)
    4,    # Diehard Bitstream (~145 MB)
    8,    # Diehard Count the 1s (stream)
    9,    # Diehard Count the 1s (byte)
    15,   # Diehard Runs (~80 MB)
    16,   # Diehard Craps
    100,  # STS Monobit (~80 MB)
    101,  # STS Runs (~80 MB)
    204,  # RGB Kolmogorov-Smirnov
    206,  # DAB DCT (~91 MB)
]
