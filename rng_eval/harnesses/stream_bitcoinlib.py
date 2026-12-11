#!/usr/bin/env python3
"""Raw byte streaming harness for real `bitcoinlib`.

Calls the actual `bitcoinlib.keys.Key().private_byte` key generator (which uses
`random.SystemRandom().randint(1, secp256k1_n - 1)` inside `bitcoinlib.keys.Key`)
across parallel worker processes to stream 32-byte keys at high throughput.
"""
from __future__ import annotations

import multiprocessing as mp
import os
import signal
import sys

signal.signal(signal.SIGPIPE, signal.SIG_DFL)


def _worker_batch(count: int) -> bytes:
    from bitcoinlib.keys import Key

    buf = bytearray()
    for _ in range(count):
        buf.extend(Key().private_byte)
    return bytes(buf)


def main() -> None:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    workers = max(1, min(os.cpu_count() or 4, 16))
    batch_keys = 128  # 4,096 bytes per worker task
    out = sys.stdout.buffer
    written = 0

    ctx = mp.get_context("fork")
    pool = ctx.Pool(processes=workers)
    try:
        pending = [pool.apply_async(_worker_batch, (batch_keys,)) for _ in range(workers * 2)]
        while limit == 0 or written < limit:
            res = pending.pop(0)
            chunk = res.get()
            if limit == 0 or written + len(chunk) < limit:
                pending.append(pool.apply_async(_worker_batch, (batch_keys,)))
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


if __name__ == "__main__":
    main()
