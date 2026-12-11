#!/usr/bin/env python3
"""Raw byte streaming harness for real `bip_utils` (bip-utils).

Calls the actual `bip_utils.Bip39EntropyGenerator(Bip39EntropyBitLen.BIT_LEN_256).Generate()`
which produces 32 raw entropy bytes per call.
"""
from __future__ import annotations

import signal
import sys

signal.signal(signal.SIGPIPE, signal.SIG_DFL)

from bip_utils import Bip39EntropyBitLen, Bip39EntropyGenerator  # noqa: E402


def main() -> None:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    gen = Bip39EntropyGenerator(Bip39EntropyBitLen.BIT_LEN_256)
    out = sys.stdout.buffer
    written = 0
    batch_calls = 2048  # 65,536 bytes per write

    try:
        while limit == 0 or written < limit:
            chunk = b"".join(gen.Generate() for _ in range(batch_calls))
            if limit > 0 and written + len(chunk) > limit:
                chunk = chunk[: limit - written]
            out.write(chunk)
            written += len(chunk)
        out.flush()
    except BrokenPipeError:
        pass


if __name__ == "__main__":
    main()
