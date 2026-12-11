#!/usr/bin/env python3
"""Export complete NIST SP 800-22r1a evaluation & run data to a formatted Excel workbook (.xlsx).

Produces five native Excel Tables covering both executive summaries and 100% of raw run data:
  1. `Summary`              - Executive summary across all 13 evaluated libraries with KPI formulas.
  2. `All Runs Summary`     - Per-run overview for every run executed (Run 1 & Run 2).
  3. `NIST Category Matrix` - 13 x 15 visual pass/fail matrix across all 15 NIST SP 800-22 tests.
  4. `All Runs Categories`  - Granular category breakdown across EVERY run (runs x 15 categories).
  5. `All 188 Subtest Rows` - Complete raw NIST STS data: all 188 subtests x every run, including C1..C10 bins.

Usage:
  uv run --with openpyxl python rng_eval/excel_export.py \
      --input nist_sts_results/comparison_summary.json \
      --output nist_sts_results/nist_800_22_summary.xlsx
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.table import Table, TableStyleInfo

STS_TESTS = [
    "Frequency",
    "BlockFrequency",
    "CumulativeSums",
    "Runs",
    "LongestRun",
    "Rank",
    "FFT",
    "NonOverlappingTemplate",
    "OverlappingTemplate",
    "Universal",
    "ApproximateEntropy",
    "RandomExcursions",
    "RandomExcursionsVariant",
    "Serial",
    "LinearComplexity",
]

NAVY_FILL = PatternFill("solid", fgColor="1B365D")
SUBHEADER_FILL = PatternFill("solid", fgColor="E8EEF5")
TOTAL_FILL = PatternFill("solid", fgColor="F2F5F9")
PASS_FILL = PatternFill("solid", fgColor="D9F2E6")
FAIL_FILL = PatternFill("solid", fgColor="F9D6D5")
WARN_FILL = PatternFill("solid", fgColor="FFF2CC")
NA_FILL = PatternFill("solid", fgColor="EFEFEF")

TITLE_FONT = Font(name="Calibri", size=14, bold=True, color="FFFFFF")
SUBTITLE_FONT = Font(name="Calibri", size=10, italic=True, color="1B365D")
HEADER_FONT = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
BODY_FONT = Font(name="Calibri", size=10, color="1F2937")
BOLD_FONT = Font(name="Calibri", size=10, bold=True, color="1F2937")
PASS_FONT = Font(name="Calibri", size=10, bold=True, color="0F5132")
FAIL_FONT = Font(name="Calibri", size=10, bold=True, color="842029")
WARN_FONT = Font(name="Calibri", size=10, bold=True, color="664D03")
NA_FONT = Font(name="Calibri", size=10, italic=True, color="6B7280")

THIN_SIDE = Side(style="thin", color="D1D5DB")
MED_NAVY = Side(style="medium", color="1B365D")
CELL_BORDER = Border(left=THIN_SIDE, right=THIN_SIDE, top=THIN_SIDE, bottom=THIN_SIDE)
TOTAL_BORDER = Border(top=MED_NAVY, bottom=MED_NAVY, left=THIN_SIDE, right=THIN_SIDE)

CENTER = Alignment(horizontal="center", vertical="center")
LEFT = Alignment(horizontal="left", vertical="center")
LEFT_WRAP = Alignment(horizontal="left", vertical="center", wrap_text=True)
RIGHT = Alignment(horizontal="right", vertical="center")


def _add_banner(ws, title: str, subtitle: str, num_cols: int) -> None:
    last_col = get_column_letter(num_cols)
    ws.merge_cells(f"A1:{last_col}1")
    ws.merge_cells(f"A2:{last_col}2")

    c1 = ws["A1"]
    c1.value = title
    c1.font = TITLE_FONT
    c1.fill = NAVY_FILL
    c1.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[1].height = 28

    c2 = ws["A2"]
    c2.value = subtitle
    c2.font = SUBTITLE_FONT
    c2.fill = SUBHEADER_FILL
    c2.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[2].height = 20

    ws.row_dimensions[3].height = 8


def _style_table_headers(ws, row_idx: int, headers: list[str]) -> None:
    ws.row_dimensions[row_idx].height = 28
    for col_idx, text in enumerate(headers, start=1):
        cell = ws.cell(row=row_idx, column=col_idx, value=text)
        cell.font = HEADER_FONT
        cell.fill = NAVY_FILL
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = CELL_BORDER


def _add_excel_table(ws, name: str, start_row: int, end_row: int, num_cols: int) -> None:
    ref = f"A{start_row}:{get_column_letter(num_cols)}{end_row}"
    tbl = Table(displayName=name, ref=ref)
    tbl.tableStyleInfo = TableStyleInfo(
        name="TableStyleMedium2",
        showFirstColumn=False,
        showLastColumn=False,
        showRowStripes=True,
        showColumnStripes=False,
    )
    ws.add_table(tbl)


def _note_for_target(item: dict[str, Any]) -> str:
    notes = item.get("rng_notes", "")
    tid = item.get("target_id", "")
    verdict = item.get("verdict", "")
    if tid == "profanity2":
        notes += (
            " [Methodological caveat: top 16 bits are intentionally zeroed structural padding "
            "for a public search offset, causing a NIST false positive on the raw 32B struct.]"
        )
    elif tid in (
        "langflow-1.10",
        "libbitcoin-system-3.6.0",
        "trust-wallet-3.1.0",
        "profanity-1.60",
        "bitcoinjs-lib-0.1.3",
        "crypto-js-3.3.0",
        "sm-crypto-0.4.0",
    ) and verdict == "PASS":
        notes += (
            " [False negative: non-cryptographic PRNG passes statistical uniformity despite weak seeding.]"
        )
    return notes


def build_excel_report(data: dict[str, Any], output_path: Path) -> Path:
    suite = data.get("nist_suite", {})
    results: list[dict[str, Any]] = data["results"]

    wb = Workbook()
    header_row = 4

    first_res = results[0] if results else {}
    bits = first_res.get("bits_per_stream", 1_000_000)
    streams = first_res.get("streams", 100)
    mb_per_run = (bits // 8 * streams) / 1e6
    total_runs = sum(len(item["runs"]) for item in results)

    # =========================================================================
    # Sheet 1: Summary
    # =========================================================================
    ws1 = wb.active
    ws1.title = "Summary"
    ws1.views.sheetView[0].showGridLines = True

    summary_headers = [
        "Target ID",
        "Library / Display Name",
        "Installed Version",
        "CVE",
        "NIST Verdict",
        "Runs",
        "Run 1 Flagged (/188)",
        "Run 1 Severe (/188)",
        "Final Run Flagged (/188)",
        "Min Uniformity P-Value",
        "Worst Category Pass Rate",
        "Collect Time (s)",
        "NIST STS Time (s)",
        "Actual Library API Exercised",
        "RNG Architecture & Interpretation Notes",
    ]
    _add_banner(
        ws1,
        f"NIST SP 800-22r1a (Official STS {suite.get('version', '2.1.2')}) — Cryptographic Library RNG Evaluation Summary",
        (
            f"Official Suite: NIST CSRC STS {suite.get('version', '2.1.2')} "
            f"(SHA-256: {suite.get('archive_sha256', '')[:16]}...)  |  "
            f"{len(results)} Libraries ({total_runs} Total Runs)  |  "
            f"{streams} streams × {bits:,} bits ({mb_per_run:.1f} MB/run)  |  15 Categories / 188 Subtests"
        ),
        len(summary_headers),
    )
    _style_table_headers(ws1, header_row, summary_headers)

    for offset, item in enumerate(results, start=1):
        r_idx = header_row + offset
        r1 = item["runs"][0]
        r_last = item["runs"][-1]
        unifs = [c["min_uniformity_p"] for c in r_last["categories"] if c.get("min_uniformity_p") is not None]
        rates = [c["worst_pass_rate"] for c in r_last["categories"] if c.get("worst_pass_rate") is not None]

        row_vals = [
            item["target_id"],
            item["display_name"],
            item.get("installed_version") or "-",
            item.get("cve") or "-",
            item["verdict"],
            len(item["runs"]),
            r1["flagged_count"],
            r1["severe_count"],
            r_last["flagged_count"],
            min(unifs) if unifs else None,
            min(rates) if rates else None,
            round(float(item["collect_seconds"]), 2),
            round(float(item["sts_seconds"]), 2),
            item["api_called"],
            _note_for_target(item),
        ]
        ws1.row_dimensions[r_idx].height = 38
        for c_idx, val in enumerate(row_vals, start=1):
            cell = ws1.cell(row=r_idx, column=c_idx, value=val)
            cell.font = BODY_FONT
            cell.border = CELL_BORDER
            if c_idx in (1, 2):
                cell.font = BOLD_FONT if c_idx == 1 else BODY_FONT
                cell.alignment = LEFT_WRAP
            elif c_idx in (3, 4, 6, 7, 8, 9):
                cell.alignment = CENTER
                if c_idx in (6, 7, 8, 9):
                    cell.number_format = "0"
            elif c_idx == 5:
                cell.alignment = CENTER
                cell.fill = PASS_FILL if val == "PASS" else (FAIL_FILL if val == "FAIL" else WARN_FILL)
                cell.font = PASS_FONT if val == "PASS" else (FAIL_FONT if val == "FAIL" else WARN_FONT)
            elif c_idx == 10:
                cell.alignment = RIGHT
                cell.number_format = "0.000000"
            elif c_idx == 11:
                cell.alignment = RIGHT
                cell.number_format = "0.0%"
            elif c_idx in (12, 13):
                cell.alignment = RIGHT
                cell.number_format = "#,##0.0"
            else:
                cell.alignment = LEFT_WRAP

    last_data_row = header_row + len(results)
    _add_excel_table(ws1, "NISTSummaryTable", header_row, last_data_row, len(summary_headers))

    kpi_row = last_data_row + 2
    ws1.row_dimensions[kpi_row].height = 24
    ws1.cell(row=kpi_row, column=1, value="TOTALS / SUMMARY").font = BOLD_FONT
    ws1.cell(row=kpi_row, column=2, value=f'=COUNTA(A{header_row + 1}:A{last_data_row})&" libraries tested"').font = BOLD_FONT
    ws1.cell(
        row=kpi_row,
        column=5,
        value=f'=COUNTIF(E{header_row + 1}:E{last_data_row},"PASS")&" PASS / "&COUNTIF(E{header_row + 1}:E{last_data_row},"FAIL")&" FAIL"',
    ).font = BOLD_FONT
    for col_idx, letter in ((6, "F"), (7, "G"), (8, "H"), (9, "I")):
        ws1.cell(row=kpi_row, column=col_idx, value=f"=SUM({letter}{header_row + 1}:{letter}{last_data_row})").number_format = "0"
    for col_idx, letter in ((12, "L"), (13, "M")):
        ws1.cell(row=kpi_row, column=col_idx, value=f"=SUM({letter}{header_row + 1}:{letter}{last_data_row})").number_format = "#,##0.0"

    for c_idx in range(1, len(summary_headers) + 1):
        c = ws1.cell(row=kpi_row, column=c_idx)
        c.fill = TOTAL_FILL
        c.border = TOTAL_BORDER
        if c_idx in (5, 6, 7, 8, 9):
            c.font, c.alignment = BOLD_FONT, CENTER
        elif c_idx in (12, 13):
            c.font, c.alignment = BOLD_FONT, RIGHT
        else:
            c.alignment = LEFT

    for idx, w in enumerate([25, 28, 17, 16, 13, 8, 15, 15, 16, 18, 18, 14, 15, 42, 62], start=1):
        ws1.column_dimensions[get_column_letter(idx)].width = w
    ws1.freeze_panes = "C5"

    # =========================================================================
    # Sheet 2: All Runs Summary (Every Run 1 & Run 2 Executed)
    # =========================================================================
    ws_runs = wb.create_sheet("All Runs Summary")
    ws_runs.views.sheetView[0].showGridLines = True

    runs_headers = [
        "Target ID",
        "Display Name",
        "Installed Version",
        "CVE",
        "Final Verdict",
        "Run Number",
        "Total Runs for Target",
        "Bits per Stream",
        "Streams",
        "Total Bytes",
        "Flagged (/188)",
        "Severe (/188)",
        "Min Uniformity P-Value",
        "Worst Pass Rate",
        "Flagged Subtest IDs",
        "Severe Subtest IDs",
        "Official Report File",
    ]
    _add_banner(
        ws_runs,
        f"All Executed NIST SP 800-22r1a Runs ({total_runs} Runs Across {len(results)} Libraries)",
        "Includes both initial Run 1 captures and independent Run 2 confirmation captures for borderline flags.",
        len(runs_headers),
    )
    _style_table_headers(ws_runs, header_row, runs_headers)

    r_idx = header_row
    for item in results:
        n_runs = len(item["runs"])
        for run in item["runs"]:
            r_idx += 1
            ws_runs.row_dimensions[r_idx].height = 24
            unifs = [c["min_uniformity_p"] for c in run["categories"] if c.get("min_uniformity_p") is not None]
            rates = [c["worst_pass_rate"] for c in run["categories"] if c.get("worst_pass_rate") is not None]
            flagged_list = run.get("flagged_ids", [])
            severe_list = run.get("severe_ids", [])
            flagged_str = ", ".join(flagged_list[:12]) + (f" (+{len(flagged_list)-12} more)" if len(flagged_list) > 12 else "")
            severe_str = ", ".join(severe_list[:12]) + (f" (+{len(severe_list)-12} more)" if len(severe_list) > 12 else "")

            vals = [
                item["target_id"],
                item["display_name"],
                item.get("installed_version") or "-",
                item.get("cve") or "-",
                item["verdict"],
                run["run_number"],
                n_runs,
                run["bits_per_stream"],
                run["streams"],
                run["total_bytes"],
                run["flagged_count"],
                run["severe_count"],
                min(unifs) if unifs else None,
                min(rates) if rates else None,
                flagged_str or "-",
                severe_str or "-",
                run.get("report_path") or "-",
            ]
            for c_idx, val in enumerate(vals, start=1):
                cell = ws_runs.cell(row=r_idx, column=c_idx, value=val)
                cell.font = BODY_FONT
                cell.border = CELL_BORDER
                if c_idx == 1:
                    cell.font, cell.alignment = BOLD_FONT, LEFT
                elif c_idx in (2, 15, 16, 17):
                    cell.alignment = LEFT_WRAP
                elif c_idx == 5:
                    cell.alignment = CENTER
                    cell.fill = PASS_FILL if val == "PASS" else FAIL_FILL
                    cell.font = PASS_FONT if val == "PASS" else FAIL_FONT
                elif c_idx in (8, 10):
                    cell.alignment = RIGHT
                    cell.number_format = "#,##0"
                elif c_idx == 13:
                    cell.alignment = RIGHT
                    cell.number_format = "0.000000"
                elif c_idx == 14:
                    cell.alignment = RIGHT
                    cell.number_format = "0.0%"
                else:
                    cell.alignment = CENTER
                    if c_idx in (6, 7, 9, 11, 12):
                        cell.number_format = "0"

    _add_excel_table(ws_runs, "NISTAllRunsSummary", header_row, r_idx, len(runs_headers))
    for idx, w in enumerate([25, 26, 17, 15, 13, 11, 14, 15, 10, 14, 14, 13, 18, 15, 36, 36, 48], start=1):
        ws_runs.column_dimensions[get_column_letter(idx)].width = w
    ws_runs.freeze_panes = "C5"

    # =========================================================================
    # Sheet 3: NIST Category Matrix (13 Libraries x 15 NIST Tests)
    # =========================================================================
    ws2 = wb.create_sheet("NIST Category Matrix")
    ws2.views.sheetView[0].showGridLines = True

    matrix_headers = ["Target ID", "Verdict", *STS_TESTS]
    _add_banner(
        ws2,
        "NIST SP 800-22r1a Category Matrix (Decisive Run Status & Worst Pass Rate per Test)",
        "Green = PASS (0 flagged)  |  Amber = Borderline flag (not severe)  |  Red = Severe FAIL  |  Gray = N/A (insufficient cycles)",
        len(matrix_headers),
    )
    _style_table_headers(ws2, header_row, matrix_headers)

    for offset, item in enumerate(results, start=1):
        r_idx = header_row + offset
        ws2.row_dimensions[r_idx].height = 24
        r_last = item["runs"][-1]
        cat_map = {c["test"]: c for c in r_last["categories"]}

        c_id = ws2.cell(row=r_idx, column=1, value=item["target_id"])
        c_id.font, c_id.alignment, c_id.border = BOLD_FONT, LEFT, CELL_BORDER

        c_v = ws2.cell(row=r_idx, column=2, value=item["verdict"])
        c_v.alignment, c_v.border = CENTER, CELL_BORDER
        c_v.fill, c_v.font = (PASS_FILL, PASS_FONT) if item["verdict"] == "PASS" else (FAIL_FILL, FAIL_FONT)

        for t_idx, test_name in enumerate(STS_TESTS, start=3):
            cat = cat_map.get(test_name)
            cell = ws2.cell(row=r_idx, column=t_idx)
            cell.alignment, cell.border = CENTER, CELL_BORDER
            if not cat or cat.get("worst_total", 0) == 0:
                cell.value = "N/A"
                cell.fill, cell.font = NA_FILL, NA_FONT
            else:
                rate_str = f"{cat['worst_passed']}/{cat['worst_total']}"
                if cat["severe"] > 0:
                    cell.value = f"FAIL ({rate_str})"
                    cell.fill, cell.font = FAIL_FILL, FAIL_FONT
                elif cat["flagged"] > 0:
                    cell.value = f"FLAG ({rate_str})"
                    cell.fill, cell.font = WARN_FILL, WARN_FONT
                else:
                    cell.value = f"PASS ({rate_str})"
                    cell.fill, cell.font = PASS_FILL, PASS_FONT

    _add_excel_table(ws2, "NISTCategoryMatrix", header_row, header_row + len(results), len(matrix_headers))
    ws2.column_dimensions["A"].width = 25
    ws2.column_dimensions["B"].width = 12
    for t_idx in range(3, len(matrix_headers) + 1):
        ws2.column_dimensions[get_column_letter(t_idx)].width = 18
    ws2.freeze_panes = "C5"

    # =========================================================================
    # Sheet 4: All Runs Categories (Every Run x 15 NIST Categories)
    # =========================================================================
    ws3 = wb.create_sheet("All Runs Categories")
    ws3.views.sheetView[0].showGridLines = True

    detail_headers = [
        "Target ID",
        "Installed Version",
        "Final Verdict",
        "Run Number",
        "Is Final Run",
        "NIST Test Category",
        "Subtests",
        "Evaluated",
        "Flagged",
        "Severe",
        "Uniformity Flagged",
        "Proportion Flagged",
        "Worst Passed",
        "Worst Total",
        "Worst Pass Rate",
        "Min Uniformity P-Value",
    ]
    _add_banner(
        ws3,
        f"NIST SP 800-22r1a Category Metrics Across All Runs ({total_runs} Runs × 15 Categories = {total_runs * 15} Rows)",
        "Complete category aggregates for both Run 1 and Run 2 — structured for PivotTables, filtering, and charts.",
        len(detail_headers),
    )
    _style_table_headers(ws3, header_row, detail_headers)

    r_idx = header_row
    for item in results:
        n_runs = len(item["runs"])
        for run in item["runs"]:
            is_final = run["run_number"] == n_runs
            for cat in run["categories"]:
                r_idx += 1
                ws3.row_dimensions[r_idx].height = 20
                vals = [
                    item["target_id"],
                    item.get("installed_version") or "-",
                    item["verdict"],
                    run["run_number"],
                    is_final,
                    cat["test"],
                    cat["subtests"],
                    cat["evaluated"],
                    cat["flagged"],
                    cat["severe"],
                    cat["uniformity_flagged"],
                    cat["proportion_flagged"],
                    cat["worst_passed"],
                    cat["worst_total"],
                    cat["worst_pass_rate"],
                    cat["min_uniformity_p"],
                ]
                for c_idx, val in enumerate(vals, start=1):
                    cell = ws3.cell(row=r_idx, column=c_idx, value=val)
                    cell.font = BODY_FONT
                    cell.border = CELL_BORDER
                    if c_idx in (1, 6):
                        cell.alignment = LEFT
                    elif c_idx == 3:
                        cell.alignment = CENTER
                        cell.fill = PASS_FILL if val == "PASS" else FAIL_FILL
                        cell.font = PASS_FONT if val == "PASS" else FAIL_FONT
                    elif c_idx == 15:
                        cell.alignment = RIGHT
                        cell.number_format = "0.0%"
                    elif c_idx == 16:
                        cell.alignment = RIGHT
                        cell.number_format = "0.000000"
                    else:
                        cell.alignment = CENTER
                        if c_idx in (4, 7, 8, 9, 10, 11, 12, 13, 14):
                            cell.number_format = "0"

    _add_excel_table(ws3, "NISTAllRunsCategories", header_row, r_idx, len(detail_headers))
    for idx, w in enumerate([25, 17, 13, 11, 12, 25, 10, 11, 10, 9, 16, 16, 13, 12, 15, 20], start=1):
        ws3.column_dimensions[get_column_letter(idx)].width = w
    ws3.freeze_panes = "C5"

    # =========================================================================
    # Sheet 5: All 188 Subtest Rows (Complete Raw Run Data: Every Run x 188 Rows)
    # =========================================================================
    ws4 = wb.create_sheet("All 188 Subtest Rows")
    ws4.views.sheetView[0].showGridLines = True

    raw_headers = [
        "Target ID",
        "Installed Version",
        "Final Verdict",
        "Run Number",
        "Is Final Run",
        "Subtest ID",
        "NIST Test Category",
        "C1",
        "C2",
        "C3",
        "C4",
        "C5",
        "C6",
        "C7",
        "C8",
        "C9",
        "C10",
        "Uniformity P-Value",
        "Uniformity Flagged",
        "Passed",
        "Total",
        "Pass Rate",
        "Proportion Flagged",
        "Any Flag",
        "Severe",
    ]
    total_subtest_rows = sum(len(run["rows"]) for item in results for run in item["runs"])
    _add_banner(
        ws4,
        f"Complete Raw NIST SP 800-22r1a Subtest Data ({total_runs} Runs × 188 Subtests = {total_subtest_rows:,} Rows)",
        "Verbatim parsed rows from every finalAnalysisReport_run*.txt, including all 10 chi-square histogram bins (C1..C10).",
        len(raw_headers),
    )
    _style_table_headers(ws4, header_row, raw_headers)

    r_idx = header_row
    for item in results:
        t_id = item["target_id"]
        t_ver = item.get("installed_version") or "-"
        t_verdict = item["verdict"]
        n_runs = len(item["runs"])
        for run in item["runs"]:
            rn = run["run_number"]
            is_final = rn == n_runs
            for srow in run["rows"]:
                r_idx += 1
                bins = srow.get("bins", [0] * 10)
                passed = srow.get("passed")
                total = srow.get("total", 0)
                pass_rate = (passed / total) if (passed is not None and total > 0) else None

                vals = [
                    t_id,
                    t_ver,
                    t_verdict,
                    rn,
                    is_final,
                    srow["id"],
                    srow["test"],
                    *bins[:10],
                    srow.get("uniformity_p"),
                    srow.get("uniformity_flagged", False),
                    passed,
                    total,
                    pass_rate,
                    srow.get("proportion_flagged", False),
                    srow.get("flagged", False),
                    srow.get("severe", False),
                ]
                for c_idx, val in enumerate(vals, start=1):
                    cell = ws4.cell(row=r_idx, column=c_idx, value=val)
                    cell.font = BODY_FONT
                    cell.border = CELL_BORDER
                    if c_idx in (1, 6, 7):
                        cell.alignment = LEFT
                    elif c_idx == 18:
                        cell.alignment = RIGHT
                        cell.number_format = "0.000000"
                    elif c_idx == 22:
                        cell.alignment = RIGHT
                        cell.number_format = "0.0%"
                    elif c_idx in (24, 25) and val is True:
                        cell.alignment = CENTER
                        cell.fill = FAIL_FILL if c_idx == 25 else WARN_FILL
                        cell.font = FAIL_FONT if c_idx == 25 else WARN_FONT
                    else:
                        cell.alignment = CENTER

    _add_excel_table(ws4, "NISTAllSubtestRows", header_row, r_idx, len(raw_headers))
    raw_widths = [24, 16, 12, 10, 11, 27, 24, *[6] * 10, 18, 16, 9, 9, 11, 16, 10, 10]
    for idx, w in enumerate(raw_widths, start=1):
        ws4.column_dimensions[get_column_letter(idx)].width = w
    ws4.freeze_panes = "G5"

    for ws in (ws1, ws_runs, ws2, ws3, ws4):
        ws.page_setup.orientation = ws.ORIENTATION_LANDSCAPE
        ws.page_setup.paperSize = ws.PAPERSIZE_LETTER
        ws.sheet_properties.pageSetUpPr.fitToPage = True
        ws.page_setup.fitToWidth = 1
        ws.page_setup.fitToHeight = 0

    output_path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(output_path)
    return output_path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--input",
        type=Path,
        default=Path("nist_sts_results/comparison_summary.json"),
        help="Path to comparison_summary.json generated by nist_rng_test.py",
    )
    ap.add_argument(
        "--output",
        type=Path,
        default=Path("nist_sts_results/nist_800_22_summary.xlsx"),
        help="Destination Excel workbook path (.xlsx)",
    )
    args = ap.parse_args()
    data = json.loads(args.input.read_text(encoding="utf-8"))
    out = build_excel_report(data, args.output)
    print(f"Exported complete Excel workbook to: {out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
