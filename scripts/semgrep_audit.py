#!/usr/bin/env python3
"""Run a folder of Semgrep rules over a folder of libraries and build reports.
 
Usage:
    python semgrep_audit.py --rules ./rules --libs ./libs --out ./report
 
Each subfolder (or loose file) directly inside --libs is treated as one library.
"""
import argparse
import csv
import fnmatch
import html
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
 
ARCHIVES = (".zip", ".jar", ".war", ".whl", ".egg", ".tar", ".tgz", ".gz", ".bz2",
            ".xz", ".gem", ".nupkg", ".crate", ".aar", ".apk")
SEVERITY_ORDER = {"CRITICAL": 0, "ERROR": 1, "HIGH": 1, "WARNING": 2, "MEDIUM": 2,
                  "INFO": 3, "LOW": 3}
 
 
def parse_args():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--rules", required=True, type=Path, help="folder of rule YAML files")
    p.add_argument("--libs", required=True, type=Path, help="folder containing the libraries")
    p.add_argument("--out", default=Path("semgrep_report"), type=Path)
    p.add_argument("--parallel", type=int, default=2, help="libraries scanned at once")
    p.add_argument("--timeout", type=int, default=1800, help="seconds per library")
    p.add_argument("--rule-timeout", type=int, default=30,
                   help="seconds one rule may spend on one file (Semgrep's default is 5)")
    p.add_argument("--skip", action="append", default=[],
                   help="library name or wildcard to leave out entirely, repeatable")
    p.add_argument("--exclude", action="append", default=[],
                   help="glob to skip, repeatable (nothing is skipped by default)")
    return p.parse_args()
 
 
def timed_scan(lib, rules, raw_file, args):
    """Scan one library. Returns (data or None, error message, seconds taken)."""
    start = time.perf_counter()
    data, error = scan(lib, rules, raw_file, args)
    return data, error, time.perf_counter() - start
 
 
def scan(lib, rules, raw_file, args):
    """Scan one library. Returns (data or None, error message)."""
    cmd = [
        "semgrep", "scan",
        "--config", rules.name,
        "--json", "--output", str(raw_file),
        "--metrics=off", "--disable-version-check",
        "--no-git-ignore",                 # ignore .gitignore
        "--x-ignore-semgrepignore-files",  # also skip the default tests/vendor/node_modules ignores
        "--max-target-bytes=0",            # no 1 MB file size limit
        "--disable-nosem",                 # report findings even if the library says "nosem"
        "--time",                          # records which rules were run
        f"--timeout={args.rule_timeout}",
        "--timeout-threshold=0",           # one slow rule must not make Semgrep skip the rest
    ]
    for pattern in args.exclude:
        cmd += ["--exclude", pattern]
    cmd.append(str(lib))
    raw_file.unlink(missing_ok=True)       # never reuse results from an earlier run
    # Windows defaults to cp1252, which crashes Semgrep on non-ASCII source code
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    try:
        proc = subprocess.run(cmd, cwd=rules.parent, env=env, capture_output=True,
                              encoding="utf-8", errors="replace", timeout=args.timeout)
    except subprocess.TimeoutExpired:
        return None, f"timed out after {args.timeout}s"
    try:
        data = json.loads(raw_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, f"semgrep exit {proc.returncode}: {proc.stderr.strip()[-1500:]}"
    if proc.returncode not in (0, 1) and not data.get("paths", {}).get("scanned"):
        msg = "; ".join(e.get("message", "") for e in data.get("errors", []))
        return None, f"semgrep exit {proc.returncode}: {(msg or proc.stderr.strip())[:1500]}"
    return data, ""
 
 
def snippet(path, start, end, cache):
    """Read matched lines ourselves (logged-out Semgrep does not include them)."""
    if path not in cache:
        try:
            cache[path] = path.read_text(encoding="utf-8", errors="replace").split("\n")
        except OSError:
            cache[path] = []
    text = "\n".join(cache[path][start - 1:min(end, start + 4)]).strip()
    return text[:300]            # keeps minified files from bloating the report
 
 
def extract(name, lib, rules, data):
    cache, findings = {}, []
    for r in data.get("results", []):
        path = Path(r["path"])
        if not path.is_absolute():
            path = rules.parent / path
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        cwe = meta.get("cwe", "")
        findings.append({
            "library": name,
            "rule": r["check_id"],
            "severity": str(extra.get("severity", "INFO")).upper(),
            "file": str(path.relative_to(lib)) if lib.is_dir() else path.name,
            "line": r["start"]["line"],
            "cwe": ", ".join(cwe) if isinstance(cwe, list) else str(cwe),
            "message": " ".join(extra.get("message", "").split()),
            "code": snippet(path, r["start"]["line"], r["end"]["line"], cache),
        })
    return findings
 
 
def csv_safe(value):
    """Stop spreadsheet apps treating scanned code as a formula."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value
 
 
def write_csv(path, header, rows):
    with path.open("w", newline="", encoding="utf-8", errors="replace") as f:
        w = csv.writer(f)
        w.writerow([csv_safe(c) for c in header])
        w.writerows([csv_safe(c) for c in row] for row in rows)
 
 
def table(header, rows):
    e = lambda v: html.escape(str(v))
    head = "".join(f"<th>{e(h)}</th>" for h in header)
    body = "".join("<tr>" + "".join(f"<td>{e(c)}</td>" for c in row) + "</tr>" for row in rows)
    return f'<div class="wrap"><table><tr>{head}</tr>{body}</table></div>'
 
 
def split_version(name):
    """'crypto-js-3.3.0' -> ('crypto-js', sort key, '3.3.0'). None if there is no version."""
    m = re.match(r"^(.+?)[-_@ ]v?(\d+(?:\.\d+)+)(.*)$", name)
    if not m:
        return None
    base, numbers, suffix = m.groups()
    suffix = re.sub(r"\.(zip|tgz|tar\.gz|jar|whl)$", "", suffix)
    # a suffix such as -rc1 sorts before the plain release
    key = (tuple(int(n) for n in numbers.split(".")), suffix == "", suffix)
    return base.lower(), key, numbers + suffix
 
 
def compare_versions(statuses, findings):
    """Compare each library version with the next newer one.
 
    Findings are matched on (rule, file, code), not line number, because lines shift
    between releases. Returns (summary rows, changed-finding rows).
    """
    groups = defaultdict(list)
    for name in statuses:
        parts = split_version(name)
        if parts:
            groups[parts[0]].append((parts[1], parts[2], name))
 
    summary, changes = [], []
    for base, versions in sorted(groups.items()):
        versions.sort()
        for (_, old_v, old), (_, new_v, new) in zip(versions, versions[1:]):
            if any(statuses[n]["status"] in ("FAILED", "NO FILES") for n in (old, new)):
                summary.append([base, old_v, new_v] + ["n/a"] * 5 + [
                                "NOT COMPARABLE", "a version was not scanned"])
                continue
            count = lambda lib: Counter((f["rule"], f["file"], " ".join(f["code"].split()))
                                        for f in findings if f["library"] == lib)
            before, after = count(old), count(new)
            removed, added = before - after, after - before
            n_old, n_new = sum(before.values()), sum(after.values())
            if n_new < n_old:
                result = "FEWER (expected)"
            elif n_new > n_old:
                result = "MORE (unexpected)"
            else:
                result = "NONE IN EITHER" if not n_old else "SAME COUNT"
            partial = [v for v, n in ((old_v, old), (new_v, new))
                       if statuses[n]["status"] == "PARTIAL"]
            note = f"partial scan: {', '.join(partial)}" if partial else ""
            summary.append([base, old_v, new_v, n_old, n_new, sum(removed.values()),
                            sum(added.values()), sum((before & after).values()),
                            result, note])
            for label, counter in (("only in older", removed), ("only in newer", added)):
                for (rule, file, code), n in sorted(counter.items()):
                    changes.append([base, old_v, new_v, label, rule, file, n, code])
    return summary, changes
 
 
def write_reports(out, libs, statuses, findings, all_rules, total_seconds):
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["rule"],
                                 f["library"], f["file"], f["line"]))
    fields = ["library", "rule", "severity", "file", "line", "cwe", "message", "code"]
    write_csv(out / "findings.csv", fields, [[f[k] for k in fields] for f in findings])
 
    names = [name for name, _ in libs]
    matrix = defaultdict(Counter)
    for f in findings:
        matrix[f["rule"]][f["library"]] += 1
    fired = sorted(matrix, key=lambda r: -sum(matrix[r].values()))
    ok = {n for n, s in statuses.items() if s["status"] != "FAILED"}
    # "-" means the library was not scanned, which is different from zero hits
    matrix_rows = [[r] + [matrix[r][n] if n in ok else "-" for n in names]
                   + [sum(matrix[r].values())] for r in fired]
    write_csv(out / "rule_by_library.csv", ["rule", *names, "total"], matrix_rows)
 
    by_rule = [[r, next(f["severity"] for f in findings if f["rule"] == r),
                sum(matrix[r].values()), len(matrix[r]), ", ".join(sorted(matrix[r]))]
               for r in fired]
    by_lib = []
    for n in names:
        s = statuses[n]
        mine = [f for f in findings if f["library"] == n]
        by_lib.append([n, s["status"], s["seconds"], s["files"] if n in ok else "-",
                       len(mine) if n in ok else "-",
                       len({f["rule"] for f in mine}) if n in ok else "-", s["note"]])
    lib_header = ["library", "status", "scan seconds", "files scanned", "findings",
                  "rules hit", "notes"]
    write_csv(out / "library_summary.csv", lib_header, by_lib)
    version_header = ["library", "older", "newer", "older findings", "newer findings",
                      "only in older", "only in newer", "in both", "result", "notes"]
    change_header = ["library", "older", "newer", "change", "rule", "file", "count", "code"]
    versions, changes = compare_versions(statuses, findings)
    write_csv(out / "version_comparison.csv", version_header, versions)
    write_csv(out / "version_changes.csv", change_header, changes)
    comparable = [v for v in versions if v[8] != "NOT COMPARABLE"]
    fewer = sum(v[8].startswith("FEWER") for v in comparable)
    version_html = (
        f"<p>{fewer} of {len(comparable)} comparable version pairs have fewer findings "
        "in the newer version.</p>" + table(version_header, versions)
        + "<details><summary>Findings that differ between versions</summary>"
        + table(change_header, changes) + "</details>"
    ) if versions else "<p>No library has two or more versions in this run.</p>"
    silent = sorted(all_rules - set(fired))
 
    details = []
    for r in fired:
        hits = [f for f in findings if f["rule"] == r]
        details.append(
            f"<details><summary>{html.escape(r)} ({len(hits)})</summary>"
            f"<p>{html.escape(hits[0]['message'])}</p>"
            + table(["library", "file", "line", "code"],
                    [[h["library"], h["file"], h["line"], h["code"]] for h in hits])
            + "</details>")
 
    page = f"""<!doctype html><meta charset="utf-8"><title>Semgrep audit</title>
<style>
body{{font:14px system-ui,sans-serif;margin:24px}} .wrap{{overflow-x:auto}}
table{{border-collapse:collapse;margin:8px 0}} th,td{{border:1px solid #ccc;padding:4px 8px;
text-align:left;vertical-align:top;white-space:pre-wrap}} th{{background:#f2f2f2}}
summary{{cursor:pointer;font-weight:600;margin:6px 0}}
</style>
<h1>Semgrep audit</h1>
<p>{datetime.now():%Y-%m-%d %H:%M} · {len(names)} libraries · {len(findings)} findings ·
{len(fired)} rules fired · total run time {total_seconds:.1f}s</p>
<h2>By library</h2>{table(lib_header, by_lib)}
<h2>Older vs newer versions</h2>{version_html}
<h2>By rule</h2>{table(["rule", "severity", "findings", "libraries hit", "which"], by_rule)}
<h2>Rule x library</h2>{table(["rule", *names, "total"], matrix_rows)}
<h2>Rules with no findings ({len(silent)})</h2>{table(["rule"], [[r] for r in silent])}
<h2>Findings</h2>{"".join(details)}
"""
    (out / "report.html").write_text(page, encoding="utf-8", errors="replace")
 
 
def error_rows(name, data):
    """One row per Semgrep error, to explain a PARTIAL status."""
    rows = []
    for e in data.get("errors", []):
        kind = e.get("type", "")
        while isinstance(kind, list) and kind:     # some types are [name, details]
            kind = kind[0]
        rows.append([name, str(kind), e.get("rule_id", ""), e.get("path", ""),
                     " ".join(e.get("message", "").split())[:500]])
    return rows
 
 
def main():
    args = parse_args()
    if not shutil.which("semgrep"):
        sys.exit("semgrep not found. Install it with: pip install semgrep")
    rules, libs_dir, out = args.rules.resolve(), args.libs.resolve(), args.out.resolve()
    for d in (rules, libs_dir):
        if not d.is_dir():
            sys.exit(f"not a folder: {d}")
 
    libs = []
    for p in sorted(libs_dir.iterdir()):
        if p.name.startswith(".") or p.resolve() == out:
            continue
        name = p.name
        if any(fnmatch.fnmatch(name.lower(), pat.rstrip("/\\").lower()) for pat in args.skip):
            print(f"skipping {name}")
            continue
        libs.append((name, p))
        if p.is_file() and p.name.lower().endswith(ARCHIVES):
            print(f"warning: {name} is an archive; extract it first or its code is not scanned")
    if not libs:
        sys.exit(f"no libraries found in {libs_dir}")
 
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    statuses, findings, all_rules, errors_out = {}, [], set(), []
 
    run_start = time.perf_counter()
 
    with ThreadPoolExecutor(max_workers=max(1, args.parallel)) as pool:
        jobs = {pool.submit(timed_scan, p, rules, raw / f"{n}.json", args): (n, p) for n, p in libs}
        for done, job in enumerate(as_completed(jobs), 1):
            name, lib = jobs[job]
            data, error, seconds = job.result()
            if data is None:
                statuses[name] = {"status": "FAILED", "files": 0, "note": error}
            else:
                found = extract(name, lib, rules, data)
                findings += found
                all_rules |= {r if isinstance(r, str) else r.get("id", "")
                              for r in data.get("time", {}).get("rules", [])}
                files = len(data.get("paths", {}).get("scanned", []))
                errors = data.get("errors", [])
                errors_out += error_rows(name, data)
                status = "PARTIAL" if errors else ("NO FILES" if not files else "OK")
                note = "" if not errors else \
                    f"{len(errors)} errors, first: {errors[0].get('message', '')[:300]}"
                statuses[name] = {"status": status, "files": files, "note": note}
            s = statuses[name]
            s["seconds"] = round(seconds, 1)
            print(f"[{done}/{len(libs)}] {name}: {s['status']}, {s['files']} files, "
                  f"{sum(f['library'] == name for f in findings)} findings, {s['seconds']}s")
 
    total_seconds = time.perf_counter() - run_start
    write_csv(out / "errors.csv", ["library", "type", "rule", "file", "message"], errors_out)
    write_reports(out, libs, statuses, findings, all_rules - {""}, total_seconds)
    print(f"\nTotal time: {total_seconds:.1f}s")
    print(f"\nReport: {out / 'report.html'}")
    failed = [n for n, s in statuses.items() if s["status"] == "FAILED"]
    if failed:
        print(f"FAILED: {', '.join(failed)}\nfirst error: {statuses[failed[0]]['note']}")
        sys.exit(2)
 
 
if __name__ == "__main__":
    main()
 