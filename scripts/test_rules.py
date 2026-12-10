"""Score Semgrep rules against annotated test files.

Layout:  rules/<name>/<name>.yaml  plus  rules/<name>/<name>.<ext>
Put an annotation on the line directly above the code it describes:
    # ruleid: <id>      weak, should be flagged
    # ok: <id>          safe, should not be flagged
    # todoruleid: <id>  weak, known miss (still counted as a miss)
    # todook: <id>      safe, known false alarm (still counted as a false alarm)
Use // instead of # for JavaScript and C++.

Usage:  python scripts/test_rules.py [rules_folder]
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ANNOTATION = re.compile(r"^\s*(?:#|//)\s*(ruleid|ok|todoruleid|todook):\s*([\w\-, ]+)")
EXTENSIONS = {".py", ".js", ".ts", ".c", ".cpp", ".cs"}


def read_labels(test_file):
    """Return {(rule_id, line_number): is_weak}."""
    labels = {}
    for number, text in enumerate(test_file.read_text(encoding="utf-8").splitlines(), 1):
        match = ANNOTATION.match(text)
        if match:
            for rule_id in match.group(2).split(","):
                labels[(rule_id.strip(), number + 1)] = match.group(1).endswith("ruleid")
    return labels


def run_semgrep(rule_file, test_file):
    """Return the set of (rule_id, line_number) that Semgrep reports."""
    command = ["semgrep", "scan", "--config", str(rule_file), str(test_file),
               "--json", "--quiet", "--no-git-ignore", "--metrics=off",
               "--disable-version-check"]
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")
    try:
        output = json.loads(result.stdout)
    except json.JSONDecodeError:
        sys.exit(f"Semgrep failed on {rule_file}:\n{result.stderr}")
    if output["errors"] or not output["paths"]["scanned"]:
        sys.exit(f"Semgrep could not scan {test_file}:\n{output['errors']}")
    return {(f["check_id"].split(".")[-1], f["start"]["line"]) for f in output["results"]}


def ratio(top, bottom):
    return f"{top / bottom:.2f}" if bottom else "n/a"


def percentage(top, bottom):
    return f"{100 * top / bottom:.0f}\\%" if bottom else "n/a"


def main():
    default = Path(__file__).resolve().parent.parent / "rules"
    rules_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    tested = 0
    all_correct = True
    totals = [0, 0, 0, 0]  # TP, FN, FP, TN
    rule_totals = {}

    for rule_file in sorted(rules_dir.rglob("*.yaml")):
        tests = [p for p in rule_file.parent.glob(rule_file.stem + ".*") if p.suffix in EXTENSIONS]
        if not tests:
            print(f"\n== {rule_file.name}: NO TEST FILE")
            all_correct = False
        for test_file in tests:
            tested += 1
            labels = read_labels(test_file)
            found = run_semgrep(rule_file, test_file)
            weak = {key for key, is_weak in labels.items() if is_weak}
            safe = set(labels) - weak

            tp, fn = len(weak & found), len(weak - found)
            fp_lines = found - weak
            tn = len(safe - found)
            fp = len(fp_lines)
            totals = [a + b for a, b in zip(totals, (tp, fn, fp, tn))]
            rule_name = rule_file.stem.split("-cve-")[0].replace("-", " ")
            counts = rule_totals.setdefault(rule_name, [0, 0, 0, 0])
            rule_totals[rule_name] = [
                total + count for total, count in zip(counts, (tp, fn, fp, tn))
            ]

            print(f"\n== {rule_file.name} against {test_file.name}")
            print(f"TP {tp}   FN {fn}   FP {fp}   TN {tn}")
            print(f"Precision           : {ratio(tp, tp + fp)}")
            print(f"Recall              : {ratio(tp, tp + fn)}")
            print(f"False-positive rate : {ratio(fp, fp + tn)}")
            for rule_id, line in sorted(weak - found, key=lambda k: k[1]):
                print(f"  missed      {test_file.name}:{line}  {rule_id}")
            for rule_id, line in sorted(fp_lines, key=lambda k: k[1]):
                note = "" if (rule_id, line) in safe else "  (line has no label)"
                print(f"  false alarm {test_file.name}:{line}  {rule_id}{note}")
            all_correct = all_correct and not fn and not fp

    if not tested:
        sys.exit(f"No rule/test pairs found under {rules_dir}")
    tp, fn, fp, tn = totals
    print(f"\n== TOTAL across {tested} test file(s)")
    print(f"TP {tp}   FN {fn}   FP {fp}   TN {tn}")
    print(f"Precision           : {ratio(tp, tp + fp)}")
    print(f"Recall              : {ratio(tp, tp + fn)}")
    print(f"False-positive rate : {ratio(fp, fp + tn)}")
    print("\n\\begin{table}")
    print("    \\centering")
    print("    \\begin{tabular}{|c|c|c|c|}")
    print("        \\hline")
    print("        Rule & Precision & Recall & False-Positive\\\\")
    print("        \\hline")
    for rule_name, (rule_tp, rule_fn, rule_fp, rule_tn) in sorted(rule_totals.items()):
        print(
            f"        {rule_name} & "
            f"{percentage(rule_tp, rule_tp + rule_fp)} & "
            f"{percentage(rule_tp, rule_tp + rule_fn)} & "
            f"{percentage(rule_fp, rule_fp + rule_tn)}\\\\"
        )
    print("        \\hline")
    print(
        f"        total & {percentage(tp, tp + fp)} & "
        f"{percentage(tp, tp + fn)} & {percentage(fp, fp + tn)}\\\\"
    )
    print("        \\hline")
    print("    \\end{tabular}")
    print("    \\caption{Semgrep Rule Precision}")
    print("    \\label{tab:rule-precision}")
    print("\\end{table}")
    sys.exit(0 if all_correct else 1)


if __name__ == "__main__":
    main()
