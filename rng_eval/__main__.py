"""Package entry point (`python -m rng_eval`)."""
from __future__ import annotations

import sys
from pathlib import Path

from .wsl_bridge import ensure_linux_or_reexec_in_wsl


def run() -> int:
    entry = Path(__file__).resolve().parent.parent / "nist_rng_test.py"
    ensure_linux_or_reexec_in_wsl(entry, sys.argv[1:])
    from .cli import main

    return main()


if __name__ == "__main__":
    raise SystemExit(run())
