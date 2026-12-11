# ECE 50877 Final Project
## Authors
Branden Fitzwater  
Ernesto De La Trinidad  
Zachary Her

# NIST SP 800-22 Cryptographic Library RNG Evaluator

**I would not recommend running this on your own computer without thoroughly understanding what each script does. There are helper scripts designed to download the NIST SP 800-22 test suite and tested libraries for our purposes, there is an inherent amount of risk involved with scripts automating downloads of content online. This program also assumes execution on a Windows computer utilizing the Windows Subsystem for Linux (WSL) with Ubuntu as the WSL operating system to execute the program itself.**

Evaluates random number generation from cryptographic and wallet libraries using the **NIST SP 800-22r1a Statistical Test Suite (`sts-2.1.2`)** published by the National Institute of Standards and Technology (NIST).

## Features

- **NIST SP 800-22 Test Suite (`sts-2.1.2`)**: Downloads (if needed), SHA-256 verifies (`0238d2f1d26e120e3cc748ed2d4c674cdc636de37fc4027c76cc2a394fff9157`), builds, and runs NIST's unmodified `assess` C binary across all **15 test categories (188 statistical rows)**.
- **15 Target Libraries**: Invokes each library's real compiled binary, WASM bundle, npm package, or isolated virtualenv package directly.
- **Transparent Windows-to-WSL2 Bridge**: Run directly from Windows PowerShell (`python nist_rng_test.py ...`) — execution transparently bridges into WSL2 Ubuntu and writes reports back to your Windows workspace.
- **Borderline Flag Confirmation**: Because evaluating 188 statistics at $\alpha = 0.01$ occasionally produces 1–3 mild borderline flags by chance on healthy CSPRNGs, borderline-only Run 1 results automatically trigger an independent Run 2 confirmation (disable with `--no-confirm`). Severe failures (`uniformity_p < 0.0001` or binomial low-tail $p < 10^{-6}$) fail immediately on Run 1.
- **Complete Reporting**: Preserves NIST's verbatim `finalAnalysisReport_run*.txt`, per-target `summary.json`, and multi-target `comparison_report.md`, `comparison_summary.csv`, and `comparison_summary.json`.

## Usage

```powershell
# List all built-in library targets
python nist_rng_test.py --list

# Verify official NIST STS 2.1.2 and check installation/provenance of all targets
python nist_rng_test.py --check

# Evaluate a single library
python nist_rng_test.py --target libbitcoin-system-3.6.0

# Compare vulnerable vs patched pairs
python nist_rng_test.py --target langflow-1.10 langflow-1.11
python nist_rng_test.py --target trust-wallet-3.1.0 trust-wallet-3.1.1
python nist_rng_test.py --target profanity-1.60 profanity2
python nist_rng_test.py --target pycrypto-2.6 pycrypto-2.6.1 --pycrypto-mode atfork
python nist_rng_test.py --target bitcoinjs-lib-0.1.3 bitcoinjs-lib-7.0.5
python nist_rng_test.py --target crypto-js-3.3.0 crypto-js-4.0.0
python nist_rng_test.py --target sm-crypto-0.4.0 sm-crypto-0.5.0

# Evaluate all libraries in parallel and generate comparative reports
python nist_rng_test.py --all --parallel-targets 6 --workers 4 --out nist_sts_results

# Evaluate any custom source (urandom, openssl, file:PATH, cmd:CMD, python:MOD:FUNC)
python nist_rng_test.py --source urandom --out nist_sts_results
```

You can also run via Python module syntax: `python -m rng_eval --all`.

## Common CLI Options

| Flag | Default | Description |
|---|---|---|
| `--bits` | `1000000` | Bits per bitstream sequence (NIST SP 800-22 minimum: `1000000`, multiple of 8). |
| `--streams` | `100` | Number of bitstreams per run (NIST SP 800-22 minimum: `55`). |
| `--workers` | `min(cpus, 8)` | Parallel collector worker processes per independent-seed library. |
| `--parallel-targets` | `1` | Number of target libraries to evaluate concurrently (e.g. `4`–`6` speeds up `--all`). |
| `--pycrypto-mode` | `atfork` | `atfork` (exercises documented `os.fork()` + `Crypto.Random.atfork()`, CVE-2013-1445) or `stream` (single-process `Crypto.Random.new().read()`). |
| `--no-confirm` | off | Skip automatic Run 2 confirmation on borderline-only flags. |
| `--keep-data` | off | Keep raw collected `.bin` sample files in the output folder. |
| `--sts-dir` | auto-cached | Optional path to a manually downloaded & unzipped NIST STS 2.1.2 directory. |
| `--out` | `nist_sts_results` | Output directory for reports. |

## Project Structure

- `nist_rng_test.py` — Main CLI entry point (transparently forwards Windows runs into WSL2).
- `rng_eval/sts_suite.py` — NIST STS 2.1.2 downloader, SHA-256 verifier, compiler, isolated runner, and 188-row report parser.
- `rng_eval/targets.py` — Registry, provenance verifier, and raw-byte collection orchestrator for all tested libraries.
- `rng_eval/collectors/` — Minimal, auditable collector scripts that directly invoke each library's real RNG/key-generation API.
- `rng_eval/runner.py` — Evaluation loop, confirmation logic, timing, and verdict classification.
- `rng_eval/report.py` — Console tables, JSON, CSV, and Markdown report writers.
- `rng_eval/wsl_bridge.py` — Transparent Windows-to-WSL2 path translator and re-exec helper.
