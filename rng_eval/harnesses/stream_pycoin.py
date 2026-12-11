#!/usr/bin/env python3
"""Raw byte streaming harness for real `pycoin`.

Calls the actual `pycoin.cmds.ku.get_entropy()` wallet entropy collector
(which combines 64 bytes from `gpg --gen-random 2 64` and 64 bytes from
`/dev/random` = 128 bytes per call). Each worker process uses an isolated
temporary `GNUPGHOME` directory to avoid GPG keyring lock contention and
cleans it up automatically on exit.
"""
from __future__ import annotations

import atexit
import multiprocessing as mp
import os
import shutil
import signal
import sys
import tempfile

signal.signal(signal.SIGPIPE, signal.SIG_DFL)

_WORKER_GNUPGHOME: str | None = None


def _cleanup_gnupghome() -> None:
    global _WORKER_GNUPGHOME
    if _WORKER_GNUPGHOME and os.path.isdir(_WORKER_GNUPGHOME):
        shutil.rmtree(_WORKER_GNUPGHOME, ignore_errors=True)
        _WORKER_GNUPGHOME = None


def _init_worker() -> None:
    global _WORKER_GNUPGHOME
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    d = tempfile.mkdtemp(prefix="pycoin_gnupg_")
    os.chmod(d, 0o700)
    os.environ["GNUPGHOME"] = d
    _WORKER_GNUPGHOME = d
    atexit.register(_cleanup_gnupghome)


def _worker_batch(calls: int) -> bytes:
    from pycoin.cmds.ku import get_entropy

    buf = bytearray()
    for _ in range(calls):
        buf.extend(get_entropy())
    return bytes(buf)


def main() -> None:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    workers = max(1, min(os.cpu_count() or 4, 16))
    calls_per_batch = 16  # 16 * 128 = 2,048 bytes per task
    out = sys.stdout.buffer
    written = 0

    ctx = mp.get_context("fork")
    pool = ctx.Pool(processes=workers, initializer=_init_worker)
    try:
        pending = [pool.apply_async(_worker_batch, (calls_per_batch,)) for _ in range(workers * 2)]
        while limit == 0 or written < limit:
            res = pending.pop(0)
            chunk = res.get()
            if limit == 0 or written + len(chunk) < limit:
                pending.append(pool.apply_async(_worker_batch, (calls_per_batch,)))
            if limit > 0 and written + len(chunk) > limit:
                chunk = chunk[: limit - written]
            out.write(chunk)
            written += len(chunk)
        out.flush()
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    finally:
        pool.terminate()
        pool.join()
        # Clean up any leftover temp dirs from terminated workers
        tmp_root = tempfile.gettempdir()
        for entry in os.listdir(tmp_root):
            if entry.startswith("pycoin_gnupg_"):
                shutil.rmtree(os.path.join(tmp_root, entry), ignore_errors=True)


if __name__ == "__main__":
    main()
