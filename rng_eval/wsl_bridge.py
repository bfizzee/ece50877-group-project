"""Transparent Windows-to-WSL execution bridge."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

WIN_DRIVE_RE = re.compile(r"^(?P<drive>[A-Za-z]):[\\/](?P<rest>.*)$")


def win_to_wsl_path(raw: str) -> str:
    """Translate a Windows drive path (e.g. C:\\foo\\bar) to /mnt/c/foo/bar."""
    m = WIN_DRIVE_RE.match(raw)
    if not m:
        return raw
    drive = m.group("drive").lower()
    rest = m.group("rest").replace("\\", "/")
    return f"/mnt/{drive}/{rest}"


def translate_arg(arg: str) -> str:
    """Translate Windows paths in CLI arguments (including file:C:\\... and --opt=C:\\...)."""
    if arg.startswith("file:"):
        return "file:" + win_to_wsl_path(arg[5:])
    if "=" in arg and arg.startswith("-"):
        flag, _, val = arg.partition("=")
        if flag == "--source" and val.startswith("file:"):
            return f"{flag}=file:{win_to_wsl_path(val[5:])}"
        return f"{flag}={win_to_wsl_path(val)}"
    return win_to_wsl_path(arg)


def ensure_linux_or_reexec_in_wsl(entry_script: Path, argv: list[str]) -> None:
    """If running natively on Windows, transparently forward execution into WSL."""
    if os.name != "nt":
        return

    if not shutil.which("wsl"):
        raise RuntimeError(
            "WSL (`wsl.exe`) was not found on PATH. Official NIST SP 800-22r1a and "
            "Dieharder 3.31.1 require a POSIX/Linux toolchain (WSL2 on Windows or native Linux)."
        )

    wsl_script = win_to_wsl_path(str(entry_script.resolve()))
    translated = [translate_arg(a) for a in argv]
    cmd = ["wsl", "--", "python3", wsl_script, *translated]
    proc = subprocess.run(cmd)
    sys.exit(proc.returncode)
