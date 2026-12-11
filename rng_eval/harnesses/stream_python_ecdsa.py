#!/usr/bin/env python3
"""Raw byte streaming harness for real `python-ecdsa` (`ecdsa`).

Calls the actual `ecdsa.util.randrange(ecdsa.SECP256k1.order)` scalar RNG used
internally by `ecdsa.SigningKey.generate(curve=ecdsa.SECP256k1)`, serializing
each generated 256-bit scalar as 32 big-endian bytes.
"""
from __future__ import annotations

import signal
import sys

signal.signal(signal.SIGPIPE, signal.SIG_DFL)

from ecdsa import SECP256k1  # noqa: E402
from ecdsa.util import randrange  # noqa: E402


def main() -> None:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    order = SECP256k1.order
    out = sys.stdout.buffer
    written = 0
    batch_calls = 2048  # 65,536 bytes per write

    try:
        while limit == 0 or written < limit:
            chunk = b"".join(randrange(order).to_bytes(32, "big") for _ in range(batch_calls))
            if limit > 0 and written + len(chunk) > limit:
                chunk = chunk[: limit - written]
            out.write(chunk)
            written += len(chunk)
        out.flush()
    except BrokenPipeError:
        pass


if __name__ == "__main__":
    main()
