import json
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
TESTCASES = ROOT / "testcases"


def scan(rule_file):
    start = time.perf_counter()
    result = subprocess.run(
        ["semgrep", "scan", "--config", str(rule_file), str(TESTCASES),"--json", "--quiet", "--metrics=off", "--disable-version-check"],
        capture_output=True, text=True,
    )
    seconds = time.perf_counter() - start
    findings = json.loads(result.stdout)["results"]
    flagged = {Path(f["path"]).resolve() for f in findings}
    return flagged, seconds


def ratio(a, b):
    return a / b if b else 0.0


def score(flagged):
    counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    wrong = []
    for path in sorted(TESTCASES.rglob("*.py")):
        if path.parent.name != "weak" and path.parent.name != "safe":
            continue

        is_weak = path.parent.name == "weak"
        is_flagged = path.resolve() in flagged
        if is_weak and is_flagged:
            counts["TP"] += 1
        elif is_weak:
            counts["FN"] += 1
            wrong.append(f"false negative (missed weak file): {path.relative_to(TESTCASES)}")
        elif is_flagged:
            counts["FP"] += 1
            wrong.append(f"false positive (flagged safe file): {path.relative_to(TESTCASES)}")
        else:
            counts["TN"] += 1
    return counts, wrong


def main():
    # to help me get going
    for rule_file in sorted(RULES.glob("*.yaml")):
        flagged, seconds = scan(rule_file)
        c, wrong = score(flagged)
        weak = c["TP"] + c["FN"]
        safe = c["FP"] + c["TN"]
        print(f"\n== {rule_file.name} (scan took {seconds:.1f}s)")
        print(f"True positives  (TP): {c['TP']:>2} of {weak} weak files correctly flagged")
        #not working...
        print(f"False negatives (FN): {c['FN']:>2} of {weak} weak files missed")
        print(f"False positives (FP): {c['FP']:>2} of {safe} safe files wrongly flagged")
        print(f"True negatives  (TN): {c['TN']:>2} of {safe} safe files correctly ignored")
        print(f"Precision           : {ratio(c['TP'], c['TP'] + c['FP']):.2f}  share of flagged files that are really weak")
        print(f"Recall              : {ratio(c['TP'], weak):.2f}  share of weak files that were caught")
        print(f"False-positive rate : {ratio(c['FP'], safe):.2f}  share of safe files wrongly flagged")
        for line in wrong:
            print("  " + line)


if __name__ == "__main__":
    main()
