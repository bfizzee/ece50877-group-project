"""Authentic raw-byte collector for actual langflow (v1.10 / v1.11).

Invokes the real `langflow.services.auth.utils.ensure_fernet_key(secret_key)` function
inside the target version's isolated virtualenv and emits the base64url-decoded 32-byte
derived Fernet keys to stdout.

Usage: <venv>/bin/python collect_langflow.py <nbytes> [start_counter]
"""
import base64
import sys

from langflow.services.auth.utils import ensure_fernet_key


def main() -> int:
    nbytes = int(sys.argv[1])
    counter = int(sys.argv[2]) if len(sys.argv) > 2 else 0

    out = sys.stdout.buffer
    written = 0
    buf = bytearray()
    chunk_limit = 65536

    while written < nbytes:
        # Short (<32-char) secret triggers the actual PRNG (v1.10) vs SHA-256 (v1.11) path.
        fernet_key_b64 = ensure_fernet_key(f"k{counter}")
        raw_key = base64.urlsafe_b64decode(fernet_key_b64)
        counter += 1
        need = nbytes - written
        if len(raw_key) > need:
            raw_key = raw_key[:need]
        buf.extend(raw_key)
        written += len(raw_key)
        if len(buf) >= chunk_limit:
            out.write(buf)
            buf.clear()

    if buf:
        out.write(buf)
    out.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
