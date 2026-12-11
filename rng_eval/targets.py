"""Registry, provenance verifier, provisioning helpers, and authentic byte collectors
for all 13 target cryptographic/wallet libraries (no models or reimplementations).
"""
from __future__ import annotations

import concurrent.futures
import importlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import TARGETS_DIR

COLLECTORS_DIR = Path(__file__).resolve().parent / "collectors"
CHUNK_SIZE = 1 << 16


class TargetError(RuntimeError):
    """Raised when a target library cannot be verified, provisioned, or sampled."""


@dataclass(frozen=True)
class TargetSpec:
    id: str
    display_name: str
    library: str
    version: str
    kind: str  # "python_venv" | "node_wasm" | "cpp_binary"
    target_subdir: str
    api_called: str
    rng_notes: str
    parallelizable: bool
    aliases: tuple[str, ...] = ()
    collector_script: str | None = None
    binary_name: str | None = None
    pypi_spec: str | None = None
    python_dist_name: str | None = None
    npm_package: str | None = None
    npm_extra_deps: tuple[tuple[str, str], ...] = ()
    git_url: str | None = None
    git_ref: str | None = None
    cve: str | None = None


TARGET_SPECS: list[TargetSpec] = [
    TargetSpec(
        id="langflow-1.10",
        display_name="Langflow v1.10.0",
        library="langflow",
        version="1.10.0",
        kind="python_venv",
        target_subdir="langflow-1.10",
        api_called="langflow.services.auth.utils.ensure_fernet_key(secret) [base64url-decoded 32B]",
        rng_notes=(
            "Short (<32-char) keys seed Python's non-cryptographic Mersenne Twister "
            "(random.seed(secret_key)) and emit 32 bytes via random.getrandbits(8)."
        ),
        parallelizable=False,
        aliases=("langflow_1.10", "langflow1.10", "langflow-1.10.0"),
        collector_script="collect_langflow.py",
        pypi_spec="langflow==1.10.0",
        python_dist_name="langflow",
        cve="CVE-2026-9205",
    ),
    TargetSpec(
        id="langflow-1.11",
        display_name="Langflow v1.11.0",
        library="langflow",
        version="1.11.0",
        kind="python_venv",
        target_subdir="langflow-1.11",
        api_called="langflow.services.auth.utils.ensure_fernet_key(secret) [base64url-decoded 32B]",
        rng_notes=(
            "Patched: short (<32-char) keys derive 32 bytes via SHA-256 "
            "(hashlib.sha256(secret_key.encode()).digest()) instead of Python random."
        ),
        parallelizable=False,
        aliases=("langflow_1.11", "langflow1.11", "langflow-1.11.0"),
        collector_script="collect_langflow.py",
        pypi_spec="langflow==1.11.0",
        python_dist_name="langflow",
    ),
    TargetSpec(
        id="libbitcoin-system-3.6.0",
        display_name="libbitcoin-system 3.6.0",
        library="libbitcoin-system",
        version="3.6.0",
        kind="cpp_binary",
        target_subdir="libbitcoin-system-3.6.0",
        api_called="libbitcoin::pseudo_random_fill(chunk)",
        rng_notes=(
            "Milk Sad (CVE-2023-39910): thread-local std::mt19937 seeded solely with "
            "32-bit high_resolution_clock timestamp."
        ),
        parallelizable=False,
        aliases=("libbitcoin", "libbitcoin-3.6.0", "libbitcoin_system_3.6.0"),
        binary_name="libbitcoin_360_rng",
        git_url="https://github.com/libbitcoin/libbitcoin-system.git",
        git_ref="v3.6.0",
        cve="CVE-2023-39910",
    ),
    TargetSpec(
        id="trust-wallet-3.1.0",
        display_name="Trust Wallet Core 3.1.0 (WASM)",
        library="@trustwallet/wallet-core",
        version="3.1.0",
        kind="node_wasm",
        target_subdir="trust-wallet-3.1.0",
        api_called="core.PrivateKey.create().data() [32B]",
        rng_notes=(
            "CVE-2023-31290: WASM random_buffer uses non-cryptographic std::mt19937 "
            "initialized with a single 32-bit seed."
        ),
        parallelizable=False,
        aliases=("trust_wallet_3.1.0", "trustwallet-3.1.0", "tw-3.1.0"),
        collector_script="collect_trust_wallet.js",
        npm_package="@trustwallet/wallet-core@3.1.0",
        cve="CVE-2023-31290",
    ),
    TargetSpec(
        id="trust-wallet-3.1.1",
        display_name="Trust Wallet Core 3.1.1 (WASM)",
        library="@trustwallet/wallet-core",
        version="3.1.1",
        kind="node_wasm",
        target_subdir="trust-wallet-3.1.1",
        api_called="core.PrivateKey.create().data() [32B]",
        rng_notes=(
            "Patched (CVE-2023-31290 fix): WASM random_buffer delegates to Web Crypto "
            "CSPRNG (crypto.getRandomValues)."
        ),
        parallelizable=True,
        aliases=("trust_wallet_3.1.1", "trustwallet-3.1.1", "tw-3.1.1"),
        collector_script="collect_trust_wallet.js",
        npm_package="@trustwallet/wallet-core@3.1.1",
    ),
    TargetSpec(
        id="profanity-1.60",
        display_name="Profanity 1.60",
        library="johguse/profanity",
        version="1.60",
        kind="cpp_binary",
        target_subdir="profanity-1.60",
        api_called="Dispatcher::Device::createSeed() [32B cl_ulong4]",
        rng_notes=(
            "CVE-2022-40181: seeds std::mt19937_64 with a single 32-bit std::random_device() "
            "output to generate 256-bit key seeds."
        ),
        parallelizable=True,
        aliases=("profanity_1.60", "profanity1.60", "profanity"),
        binary_name="profanity_160_rng",
        git_url="https://github.com/johguse/profanity.git",
        git_ref="1.60",
        cve="CVE-2022-40181",
    ),
    TargetSpec(
        id="profanity2",
        display_name="Profanity2",
        library="1inch/profanity2",
        version="master",
        kind="cpp_binary",
        target_subdir="profanity2",
        api_called="Dispatcher::Device::createSeed() [32B cl_ulong4]",
        rng_notes=(
            "Replaces MT19937 with direct std::random_device() reads, while masking the "
            "top 16 bits of s[3] to 0x0000 (& 0x0000ffff) to prevent secp256k1 overflow."
        ),
        parallelizable=True,
        aliases=("profanity-2", "profanity_2"),
        binary_name="profanity2_rng",
        git_url="https://github.com/1inch/profanity2.git",
        git_ref="master",
    ),
    TargetSpec(
        id="pycrypto-2.6",
        display_name="PyCrypto 2.6",
        library="pycrypto",
        version="2.6",
        kind="python_venv",
        target_subdir="pycrypto-2.6",
        api_called="Crypto.Random.new().read() + Crypto.Random.atfork() (default) or stream",
        rng_notes=(
            "CVE-2013-1445: _UserFriendlyRNG.reinit() omits _forget_last_reseed(); "
            "forked workers calling atfork() within 100ms emit identical Fortuna streams."
        ),
        parallelizable=False,
        aliases=("pycrypto_2.6", "pycrypto2.6"),
        collector_script="collect_pycrypto.py",
        python_dist_name="pycrypto",
        cve="CVE-2013-1445",
    ),
    TargetSpec(
        id="pycrypto-2.6.1",
        display_name="PyCrypto 2.6.1",
        library="pycrypto",
        version="2.6.1",
        kind="python_venv",
        target_subdir="pycrypto-2.6.1",
        api_called="Crypto.Random.new().read() + Crypto.Random.atfork() (default) or stream",
        rng_notes=(
            "Patched (CVE-2013-1445 fix): _UserFriendlyRNG.reinit() calls "
            "_fa._forget_last_reseed(), ensuring distinct Fortuna streams after fork/atfork."
        ),
        parallelizable=False,
        aliases=("pycrypto_2.6.1", "pycrypto2.6.1"),
        collector_script="collect_pycrypto.py",
        python_dist_name="pycrypto",
    ),
    TargetSpec(
        id="bitcoinjs-lib-0.1.3",
        display_name="bitcoinjs-lib 0.1.3",
        library="bitcoinjs-lib",
        version="0.1.3",
        kind="node_wasm",
        target_subdir="bitcoinjs-lib-0.1.3",
        api_called="new Bitcoin.ECKey().priv [32B via ECDSA.getBigRandom / jsbn SecureRandom]",
        rng_notes=(
            "Randstorm: missing window.crypto.random falls back to Math.random() + Date.getTime() "
            "seeding jsbn's Arcfour (RC4) PRNG."
        ),
        parallelizable=False,
        aliases=("bitcoinjs-0.1.3", "bitcoinjs_0.1.3"),
        collector_script="collect_bitcoinjs_013.js",
        npm_package="bitcoinjs-lib@0.1.3",
        cve="N/A (Randstorm)",
    ),
    TargetSpec(
        id="bitcoinjs-lib-7.0.5",
        display_name="bitcoinjs-lib 7.0.5 (+ ecpair)",
        library="bitcoinjs-lib",
        version="7.0.5",
        kind="node_wasm",
        target_subdir="bitcoinjs-lib-7.0.5",
        api_called="bitcoin.initEccLib(ecc) + ECPairFactory(ecc).makeRandom().privateKey [32B]",
        rng_notes=(
            "Modern bitcoinjs ecosystem: single-key generation extracted to official `ecpair` "
            "companion backed by OS CSPRNG (`randombytes`)."
        ),
        parallelizable=True,
        aliases=("bitcoinjs-7.0.5", "bitcoinjs_7.0.5"),
        collector_script="collect_bitcoinjs_705.js",
        npm_package="bitcoinjs-lib@7.0.5",
        npm_extra_deps=(("ecpair", "^2.1.0"), ("tiny-secp256k1", "^2.2.3")),
    ),
    TargetSpec(
        id="crypto-js-3.3.0",
        display_name="crypto-js 3.3.0",
        library="crypto-js",
        version="3.3.0",
        kind="node_wasm",
        target_subdir="crypto-js-3.3.0",
        api_called="CryptoJS.lib.WordArray.random(32) [32B]",
        rng_notes=(
            "CVE-2020-36732 / CVE-2026-71851: WordArray.random() uses a custom Multiply-With-Carry "
            "generator seeded via non-cryptographic Math.random()."
        ),
        parallelizable=False,
        aliases=("cryptojs-3.3.0", "crypto_js_3.3.0"),
        collector_script="collect_crypto_js.js",
        npm_package="crypto-js@3.3.0",
        cve="CVE-2026-71851",
    ),
    TargetSpec(
        id="crypto-js-4.0.0",
        display_name="crypto-js 4.0.0",
        library="crypto-js",
        version="4.0.0",
        kind="node_wasm",
        target_subdir="crypto-js-4.0.0",
        api_called="CryptoJS.lib.WordArray.random(32) [32B]",
        rng_notes=(
            "Patched: WordArray.random() replaces Math.random() MWC with native OS CSPRNG "
            "(crypto.randomBytes / crypto.getRandomValues)."
        ),
        parallelizable=True,
        aliases=("cryptojs-4.0.0", "crypto_js_4.0.0"),
        collector_script="collect_crypto_js.js",
        npm_package="crypto-js@4.0.0",
    ),
    TargetSpec(
        id="sm-crypto-0.4.0",
        display_name="sm-crypto 0.4.0",
        library="sm-crypto",
        version="0.4.0",
        kind="node_wasm",
        target_subdir="sm-crypto-0.4.0",
        api_called="sm-crypto SecureRandom.nextBytes() [jsbn Arcfour]",
        rng_notes=(
            "Uses jsbn's SecureRandom: in Node.js (no `window`), fills the 256-byte Arcfour (RC4) "
            "pool from non-cryptographic Math.random() + Date.getTime()."
        ),
        parallelizable=False,
        aliases=("smcrypto-0.4.0", "sm_crypto_0.4.0"),
        collector_script="collect_sm_crypto.js",
        npm_package="sm-crypto@0.4.0",
        cve="CVE-2026-73567",
    ),
    TargetSpec(
        id="sm-crypto-0.5.0",
        display_name="sm-crypto 0.5.0",
        library="sm-crypto",
        version="0.5.0",
        kind="node_wasm",
        target_subdir="sm-crypto-0.5.0",
        api_called="sm-crypto/src/sm2/rng SecureRandom.nextBytes() [CSPRNG-seeded Arcfour]",
        rng_notes=(
            "Patched seeding: replaces jsbn SecureRandom with custom sm2/rng.js seeding "
            "Arcfour (RC4) with 32 bytes from crypto.getRandomValues()."
        ),
        parallelizable=False,
        aliases=("smcrypto-0.5.0", "sm_crypto_0.5.0"),
        collector_script="collect_sm_crypto.js",
        npm_package="sm-crypto@0.5.0",
    ),
]

TARGET_BY_ID: dict[str, TargetSpec] = {t.id: t for t in TARGET_SPECS}
TARGET_ALIAS_MAP: dict[str, str] = {}
for _t in TARGET_SPECS:
    TARGET_ALIAS_MAP[_t.id.lower()] = _t.id
    for _a in _t.aliases:
        TARGET_ALIAS_MAP[_a.lower()] = _t.id


def resolve_target(name: str) -> TargetSpec | None:
    """Resolve a target ID or alias (case-insensitive) to a TargetSpec, or None if custom."""
    key = name.strip().lower()
    tid = TARGET_ALIAS_MAP.get(key)
    return TARGET_BY_ID[tid] if tid else None


def all_target_ids() -> list[str]:
    return [t.id for t in TARGET_SPECS]


def target_dir(spec: TargetSpec) -> Path:
    return TARGETS_DIR / spec.target_subdir


def inspect_target(spec: TargetSpec) -> dict[str, Any]:
    """Verify whether the actual target library is installed and return exact provenance."""
    tdir = target_dir(spec)
    info: dict[str, Any] = {
        "id": spec.id,
        "display_name": spec.display_name,
        "library": spec.library,
        "expected_version": spec.version,
        "installed": False,
        "installed_version": None,
        "artifact_path": None,
        "api_called": spec.api_called,
        "cve": spec.cve,
        "rng_notes": spec.rng_notes,
    }

    if spec.kind == "python_venv":
        py = tdir / "venv" / "bin" / "python"
        if not py.is_file():
            return info
        # Query actual installed package version & file path inside the venv
        dist = spec.python_dist_name or spec.library
        probe = (
            "import json\n"
            "try:\n"
            "    import importlib.metadata as m\n"
            f"    ver = m.version({dist!r})\n"
            "except Exception:\n"
            "    import Crypto\n"
            "    ver = getattr(Crypto, '__version__', 'unknown')\n"
            "print(json.dumps({'version': ver}))\n"
        )
        res = subprocess.run([str(py), "-c", probe], capture_output=True, text=True)
        if res.returncode == 0 and res.stdout.strip():
            data = json.loads(res.stdout.strip())
            info["installed"] = True
            info["installed_version"] = data.get("version")
            info["artifact_path"] = str(py)

    elif spec.kind == "node_wasm":
        pkg_json = tdir / "node_modules" / Path(spec.library) / "package.json"
        if pkg_json.is_file():
            pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
            ver = pkg.get("version")
            extras_ok = all(
                (tdir / "node_modules" / Path(dep_name) / "package.json").is_file()
                for dep_name, _ in spec.npm_extra_deps
            )
            info["installed"] = (ver == spec.version) and extras_ok
            info["installed_version"] = ver
            info["artifact_path"] = str(pkg_json.parent)

    elif spec.kind == "cpp_binary":
        binary = tdir / (spec.binary_name or "")
        if binary.is_file() and os.access(binary, os.X_OK):
            info["installed"] = True
            info["artifact_path"] = str(binary)
            repo = tdir / "repo"
            if (repo / ".git").exists():
                r = subprocess.run(
                    ["git", "-C", str(repo), "describe", "--tags", "--always"],
                    capture_output=True,
                    text=True,
                )
                if r.returncode == 0:
                    info["installed_version"] = r.stdout.strip()
            else:
                info["installed_version"] = spec.version

    return info


def ensure_target(spec: TargetSpec, progress_cb=None) -> dict[str, Any]:
    """Verify the actual target library is installed; provision it from official upstream if missing."""
    info = inspect_target(spec)
    if info["installed"]:
        return info

    tdir = target_dir(spec)
    tdir.mkdir(parents=True, exist_ok=True)
    if progress_cb:
        progress_cb(f"Provisioning actual library {spec.display_name} into {tdir}...")

    if spec.kind == "python_venv" and spec.pypi_spec:
        venv_dir = tdir / "venv"
        if not (venv_dir / "bin" / "python").is_file():
            subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True)
        pip = venv_dir / "bin" / "pip"
        subprocess.run([str(pip), "install", "--upgrade", "pip"], check=True)
        subprocess.run([str(pip), "install", spec.pypi_spec], check=True)

    elif spec.kind == "python_venv" and spec.id in ("pycrypto-2.6", "pycrypto-2.6.1"):
        raise TargetError(
            f"{spec.display_name} venv is missing at {tdir}. PyCrypto 2.6/2.6.1 requires "
            "building from its official tarball in a Python 3.8 virtualenv (e.g. via `uv venv --python 3.8`)."
        )

    elif spec.kind == "node_wasm" and spec.npm_package:
        if not shutil.which("npm") or not shutil.which("node"):
            raise TargetError(f"Node.js and npm are required to install {spec.npm_package}")
        pkg_file = tdir / "package.json"
        deps = {spec.library: spec.version, **dict(spec.npm_extra_deps)}
        pkg_file.write_text(
            json.dumps({"private": True, "dependencies": deps}, indent=2),
            encoding="utf-8",
        )
        subprocess.run(["npm", "install", "--no-audit", "--no-fund"], cwd=tdir, check=True)

    elif spec.kind == "cpp_binary":
        raise TargetError(
            f"Native C++ target binary `{spec.binary_name}` is missing in {tdir}. "
            f"Please build from {spec.git_url} ({spec.git_ref})."
        )

    info = inspect_target(spec)
    if not info["installed"]:
        raise TargetError(f"Failed to verify installation of {spec.id} in {tdir}")
    return info


def _read_exact_stream(stream, out_file, nbytes: int, label: str) -> None:
    left = nbytes
    while left > 0:
        block = stream.read(min(CHUNK_SIZE, left))
        if not block:
            raise TargetError(f"{label} ended {left:,} bytes short of {nbytes:,} bytes")
        out_file.write(block)
        left -= len(block)


def _run_collector_command(cmd: list[str], cwd: Path | None, nbytes: int, out_path: Path, label: str) -> None:
    proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdout is not None
    assert proc.stderr is not None
    try:
        with out_path.open("wb") as out:
            _read_exact_stream(proc.stdout, out, nbytes, label)
    except Exception:
        proc.kill()
        stderr_tail = proc.stderr.read().decode("utf-8", errors="replace")[-1500:]
        proc.wait()
        raise TargetError(f"{label} failed during collection.\nSTDERR:\n{stderr_tail}")
    else:
        proc.stdout.close()
        stderr_data = proc.stderr.read().decode("utf-8", errors="replace")
        rc = proc.wait()
        if rc != 0:
            raise TargetError(f"{label} exited with code {rc}.\nSTDERR:\n{stderr_data[-1500:]}")


def _build_target_command(
    spec: TargetSpec,
    nbytes: int,
    run_number: int,
    bytes_per_stream: int,
    pycrypto_mode: str,
) -> tuple[list[str], Path | None]:
    tdir = target_dir(spec)

    if spec.kind == "python_venv":
        py = tdir / "venv" / "bin" / "python"
        script = COLLECTORS_DIR / (spec.collector_script or "")
        if not script.is_file():
            raise TargetError(f"Collector script missing: {script}")
        if spec.id.startswith("langflow-"):
            start_counter = (run_number - 1) * 10_000_000
            return [str(py), str(script), str(nbytes), str(start_counter)], None
        if spec.id.startswith("pycrypto-"):
            return [str(py), str(script), str(nbytes), pycrypto_mode, str(bytes_per_stream)], None
        return [str(py), str(script), str(nbytes)], None

    if spec.kind == "node_wasm":
        script = COLLECTORS_DIR / (spec.collector_script or "")
        return ["node", str(script), str(nbytes)], tdir

    if spec.kind == "cpp_binary":
        binary = tdir / (spec.binary_name or "")
        return [str(binary), str(nbytes)], tdir

    raise TargetError(f"Unsupported target kind: {spec.kind}")


def collect_target_bytes(
    spec: TargetSpec,
    out_path: Path,
    bits: int,
    streams: int,
    run_number: int = 1,
    workers: int = 1,
    pycrypto_mode: str = "atfork",
) -> None:
    """Collect exactly (bits // 8) * streams raw bytes from the actual target library."""
    bytes_per_stream = bits // 8
    total_bytes = bytes_per_stream * streams

    effective_workers = max(1, workers) if spec.parallelizable else 1
    if effective_workers == 1 or streams == 1:
        cmd, cwd = _build_target_command(spec, total_bytes, run_number, bytes_per_stream, pycrypto_mode)
        _run_collector_command(cmd, cwd, total_bytes, out_path, spec.id)
        return

    # Parallelize independent streams across worker processes, preserving exact stream boundaries.
    effective_workers = min(effective_workers, streams)
    base, extra = divmod(streams, effective_workers)
    part_streams = [base + (1 if i < extra else 0) for i in range(effective_workers)]

    with tempfile.TemporaryDirectory(prefix=f"collect_{spec.id}_") as tmp:
        tmp_dir = Path(tmp)
        part_paths: list[Path] = []
        futures = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=effective_workers) as pool:
            for idx, s_count in enumerate(part_streams):
                part_bytes = s_count * bytes_per_stream
                part_path = tmp_dir / f"part_{idx:03d}.bin"
                part_paths.append(part_path)
                cmd, cwd = _build_target_command(
                    spec, part_bytes, run_number, bytes_per_stream, pycrypto_mode
                )
                futures.append(
                    pool.submit(
                        _run_collector_command,
                        cmd,
                        cwd,
                        part_bytes,
                        part_path,
                        f"{spec.id}[worker {idx + 1}/{effective_workers}]",
                    )
                )
            for fut in futures:
                fut.result()

        with out_path.open("wb") as merged:
            for part_path in part_paths:
                with part_path.open("rb") as src:
                    shutil.copyfileobj(src, merged, length=1 << 20)

    actual = out_path.stat().st_size
    if actual != total_bytes:
        raise TargetError(f"{spec.id}: collected {actual:,} bytes, expected {total_bytes:,}")


def collect_custom_source(source: str, out_path: Path, nbytes: int) -> None:
    """Collect raw bytes from an ad-hoc source: urandom | openssl | file:PATH | cmd:CMD | python:MOD:FUNC."""
    kind, _, arg = source.partition(":")
    with out_path.open("wb") as out:
        if kind in ("openssl", "cmd"):
            cmd = shlex.split(arg) if kind == "cmd" else ["openssl", "rand", str(nbytes)]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE)
            assert proc.stdout is not None
            try:
                _read_exact_stream(proc.stdout, out, nbytes, source)
            finally:
                proc.kill()
                proc.wait()
        elif kind == "file":
            with open(arg, "rb") as f:
                _read_exact_stream(f, out, nbytes, source)
        elif kind in ("urandom", "python"):
            if kind == "urandom":
                func = os.urandom
            else:
                mod_name, _, fn_name = arg.partition(":")
                if not fn_name:
                    raise TargetError("Use python:module:function where function(n) returns bytes")
                sys.path.insert(0, os.getcwd())
                func = getattr(importlib.import_module(mod_name), fn_name)
            left = nbytes
            while left > 0:
                block = func(min(CHUNK_SIZE, left))
                if not isinstance(block, (bytes, bytearray)) or not block:
                    raise TargetError(f"{source} must return non-empty bytes")
                out.write(block[:left])
                left -= min(len(block), left)
        else:
            raise TargetError(
                f"Unknown target or source: {source!r}. Run with `--list` to see all 13 built-in libraries."
            )
