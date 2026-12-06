import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = sorted((ROOT / "rules").glob("*.yaml"))


def scan(target):
    command = ["semgrep", "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check"]
    for rule in RULES:
        command += ["--config", str(rule)]
    command.append(str(target))
    start = time.perf_counter()
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")
    seconds = time.perf_counter() - start
    output = json.loads(result.stdout)
    return output["results"], len(output["paths"]["scanned"]), seconds


def show(finding):
    path = Path(finding["path"])
    line = finding["start"]["line"]
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    print(f"\n{path}:{line}")
    print(f"rule: {finding['check_id'].split('.')[-1]}")
    for number in range(max(1, line - 8), min(len(lines), line + 3) + 1):
        marker = ">" if number == line else " "
        print(f"{number:6} {marker} {lines[number - 1]}")


def review(findings):
    real = 0
    start = time.perf_counter()
    for index, finding in enumerate(findings, 1):
        print(f"\n--- finding {index} of {len(findings)}")
        show(finding)
        answer = ""
        while answer not in ("y", "n"):
            answer = input("Real weakness? (y/n): ").strip().lower()
        if answer == "y":
            real += 1
    return real, time.perf_counter() - start


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python3 scripts/scan_and_review.py <library folder>")
    target = Path(sys.argv[1])
    findings, files, scan_seconds = scan(target)
    print(f"Scanned {files} files in {scan_seconds:.1f}s, {len(findings)} findings")
    real, review_seconds = review(findings)
    print(f"\n== {target.name}")
    print(f"findings          : {len(findings)}")
    print(f"real              : {real}")
    print(f"scan time (s)     : {scan_seconds:.1f}")
    print(f"review time (min) : {review_seconds / 60:.1f}")


if __name__ == "__main__":
    main()
