#!/usr/bin/env python3
"""Reproducible profile for examples/sample_patients.csv — investigator smoke test."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

REPO = Path(__file__).resolve().parents[1]
INPUT = REPO / "examples" / "sample_patients.csv"
OUT_MD = Path(__file__).resolve().parent / "sample_patients_profile.md"
OUT_JSON = Path(__file__).resolve().parent / "sample_patients_profile.json"
SLUG = "sample_patients"


def main() -> None:
    df = pd.read_csv(INPUT)
    n_rows, n_cols = df.shape

    nulls = {c: int(df[c].isna().sum()) for c in df.columns}
    distinct = {c: int(df[c].nunique(dropna=True)) for c in df.columns}
    dup_rows = int(df.duplicated().sum())

    age_sentinel = int((df["age"] == -1).sum()) if "age" in df.columns else 0
    key_violations = int(df.groupby(["patient_id", "visit_date"]).size().gt(1).sum())

    flags = []
    if age_sentinel:
        flags.append(
            {
                "severity": "blocker",
                "columns": ["age"],
                "finding": "-1 used as missing sentinel",
                "evidence": f"{age_sentinel} row(s)",
                "fix": "map -1 to null before any mean",
                "affects": "age statistics",
            }
        )
    if dup_rows:
        flags.append(
            {
                "severity": "high",
                "columns": ["*"],
                "finding": "fully duplicated rows",
                "evidence": f"{dup_rows} row(s), {dup_rows / n_rows:.1%} of rows",
                "fix": "drop_duplicates or investigate source export",
                "affects": "row counts",
            }
        )

    summary = {
        "file": str(INPUT.relative_to(REPO)),
        "profile_scope": {"mode": "complete", "sample_rows": n_rows, "sampled_fraction": 1.0, "method": "full_load"},
        "rows": n_rows,
        "columns": n_cols,
        "grain": {"asserted": "one row per patient visit", "confirmed": key_violations == 0, "violating_groups": key_violations},
        "candidate_keys": [["patient_id", "visit_date"]] if key_violations == 0 else [],
        "duplicate_rows": {"count": dup_rows, "share": round(dup_rows / n_rows, 4) if n_rows else 0},
        "columns_detail": [
            {
                "name": c,
                "dtype": str(df[c].dtype),
                "null_count": nulls[c],
                "null_share": round(nulls[c] / n_rows, 4) if n_rows else 0,
                "distinct": distinct[c],
            }
            for c in df.columns
        ],
        "flags": flags,
    }

    OUT_JSON.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    lines = [
        f"# Dataset profile — {INPUT.name}",
        "Scope: complete",
        f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} · Script: profile/profile_{SLUG}.py",
        "",
        "## 1. Verdict",
        f"Synthetic patient visits ({n_rows} rows, {n_cols} columns). Grain is one row per visit; "
        + ("grain check passes." if key_violations == 0 else f"grain check fails ({key_violations} duplicate groups)."),
        "",
        "## 2. Ranked data-quality flags",
        "| Severity | Column(s) | Finding | Evidence | Recommended fix | Affects |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for f in flags:
        lines.append(
            f"| {f['severity']} | {f['columns']} | {f['finding']} | {f['evidence']} | {f['fix']} | {f['affects']} |"
        )
    if not flags:
        lines.append("| — | — | No blockers | — | — | — |")

    lines.extend(
        [
            "",
            "## 3. Shape and structure",
            f"- Rows: {n_rows:,}",
            f"- Columns: {n_cols}",
            "",
            "## 7. Keys and duplicates",
            f"- Fully duplicated rows: {dup_rows}",
            f"- Groups with duplicate (patient_id, visit_date): {key_violations}",
            "",
            "## 11. Recommended analysis plan",
            "- **Usable after cleaning:** `age` (remap -1), dedupe identical rows",
            "- **Usable as-is:** `site_id`, `outcome`",
        ]
    )
    OUT_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_MD.relative_to(REPO)} and {OUT_JSON.relative_to(REPO)}")


if __name__ == "__main__":
    main()