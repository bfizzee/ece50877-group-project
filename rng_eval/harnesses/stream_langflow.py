#!/usr/bin/env python3
"""Raw byte streaming harness for real Langflow (v1.10 / v1.11).

Calls the actual `langflow.services.auth.utils.ensure_fernet_key(secret)` function
with short (< 32 char) key inputs and decodes the returned urlsafe-base64 Fernet
key back to 32 raw bytes per call:
- In Langflow 1.10.0, short keys seed Python's MT19937 (`random.seed` + `random.getrandbits(8)`).
- In Langflow 1.11.0, short keys derive 32 bytes via `hashlib.sha256(secret.encode()).digest()`.
"""
from __future__ import annotations

import base64
import signal
import sys

signal.signal(signal.SIGPIPE, signal.SIG_DFL)

from langflow.services.auth.utils import ensure_fernet_key  # noqa: E402


def main() -> None:
    limit = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    out = sys.stdout.buffer
    written = 0
    counter = 0
    batch = bytearray()
    batch_target = 65536

    try:
        while limit == 0 or written < limit:
            batch.clear()
            while len(batch) < batch_target:
                # Short key (< 32 chars) exercises ensure_fernet_key's short-key derivation path
                key_b64 = ensure_fernet_key(f"lf{counter}")
                counter += 1
                batch.extend(base64.urlsafe_b64decode(key_b64))
            chunk = bytes(batch)
            if limit > 0 and written + len(chunk) > limit:
                chunk = chunk[: limit - written]
            out.write(chunk)
            written += len(chunk)
        out.flush()
    except BrokenPipeError:
        pass


if __name__ == "__main__":
    main()
