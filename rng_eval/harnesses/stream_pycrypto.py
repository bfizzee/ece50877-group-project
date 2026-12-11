#!/usr/bin/env python3
"""Raw byte streaming harness for real PyCrypto (v2.6 / v2.6.1).

Supports two real-library execution modes:
- `atfork` (default): initializes `Crypto.Random.new()` in the parent process,
  reads 16 bytes, then forks worker child processes that invoke the official
  `Crypto.Random.atfork()` followed by `Crypto.Random.new().read(4096)`.
  In PyCrypto 2.6 (CVE-2013-1445), `atfork()` fails to clear Fortuna's 100ms
  reseed timer, causing forked children within each 100ms window to emit
  identical random streams. PyCrypto 2.6.1 fixes this via `_forget_last_reseed()`.
- `single`: streams continuously from `Crypto.Random.new().read(65536)` in a
  single process without forking.
"""
from __future__ import annotations

import argparse
import os
import signal
import sys

signal.signal(signal.SIGPIPE, signal.SIG_DFL)

from Crypto import Random  # noqa: E402


def stream_single(limit: int) -> None:
    rng = Random.new()
    out = sys.stdout.buffer
    written = 0
    chunk_size = 65536
    try:
        while limit == 0 or written < limit:
            want = chunk_size if limit == 0 else min(chunk_size, limit - written)
            out.write(rng.read(want))
            written += want
        out.flush()
    except BrokenPipeError:
        pass


def stream_atfork(limit: int, fork_chunk: int = 4096) -> None:
    # Parent initializes Fortuna RNG and draws 16 bytes, setting last_reseed timestamp
    parent_rng = Random.new()
    _ = parent_rng.read(16)

    out = sys.stdout.buffer
    written = 0
    try:
        while limit == 0 or written < limit:
            want = fork_chunk if limit == 0 else min(fork_chunk, limit - written)
            r_fd, w_fd = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(r_fd)
                try:
                    Random.atfork()
                    data = Random.new().read(want)
                    view = memoryview(data)
                    sent = 0
                    while sent < len(data):
                        sent += os.write(w_fd, view[sent:])
                finally:
                    os.close(w_fd)
                    os._exit(0)
            else:
                os.close(w_fd)
                chunks = []
                got = 0
                try:
                    while got < want:
                        b = os.read(r_fd, want - got)
                        if not b:
                            break
                        chunks.append(b)
                        got += len(b)
                finally:
                    os.close(r_fd)
                    os.waitpid(pid, 0)
                block = b"".join(chunks)
                if not block:
                    raise RuntimeError("Forked PyCrypto child returned 0 bytes")
                out.write(block)
                written += len(block)
        out.flush()
    except BrokenPipeError:
        pass


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["atfork", "single"], default="atfork")
    ap.add_argument("--fork-chunk", type=int, default=4096)
    ap.add_argument("limit", nargs="?", type=int, default=0)
    args = ap.parse_args()

    if args.mode == "single":
        stream_single(args.limit)
    else:
        stream_atfork(args.limit, args.fork_chunk)


if __name__ == "__main__":
    main()
