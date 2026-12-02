#!/usr/bin/env python3
"""Profile Resources_GetActionResultsById export (Siemplify/SOAR action result envelope)."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

REPO = Path(__file__).resolve().parents[1]
DEFAULT_INPUT = Path(
    "/home/ubuntu/.cursor/projects/agent-repos-investigator/uploads/"
    "Resources_GetActionResultsById_02-12-2026_12_08_19.json_a072.txt"
)
SLUG = "resources_get_action_results_by_id_02_12_2026_12_08_19"
OUT_MD = Path(__file__).resolve().parent / f"{SLUG}_profile.md"
OUT_JSON = Path(__file__).resolve().parent / f"{SLUG}_profile.json"

MISSING_TOKENS = {"", "NA", "N/A", "none", "None", "null", "NULL", "-", "?"}


def load_root(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def parse_embedded_json(raw: str | None) -> Any:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None
    if isinstance(raw, (dict, list)):
        return raw
    return json.loads(raw)


def list_to_df(rows: list[Any], name: str) -> pd.DataFrame | None:
    if not rows:
        return None
    if not isinstance(rows, list):
        return None
    if not all(isinstance(r, dict) for r in rows):
        return pd.DataFrame({"value": rows})
    return pd.json_normalize(rows, sep=".")


def iqr_outlier_count(series: pd.Series) -> int:
    s = pd.to_numeric(series, errors="coerce").dropna()
    if len(s) < 4:
        return 0
    q1, q3 = s.quantile(0.25), s.quantile(0.75)
    iqr = q3 - q1
    if iqr == 0:
        return 0
    low, high = q1 - 1.5 * iqr, q3 + 1.5 * iqr
    return int(((s < low) | (s > high)).sum())


def robust_z_outlier_count(series: pd.Series) -> int:
    s = pd.to_numeric(series, errors="coerce").dropna()
    if len(s) < 2:
        return 0
    med = s.median()
    mad = (s - med).abs().median()
    if mad == 0:
        return 0
    z = 0.6745 * (s - med) / mad
    return int((z.abs() > 3.5).sum())


def sentinels_in_series(series: pd.Series) -> list[Any]:
    found: list[Any] = []
    if series.dtype.kind in "iuf":
        for val in (-1, 0, 999, 9999):
            if (series == val).any():
                found.append(val)
    as_str = series.astype(str)
    for tok in MISSING_TOKENS:
        if (as_str == tok).any():
            found.append(tok)
    return found


def column_dictionary(df: pd.DataFrame) -> list[dict[str, Any]]:
    rows = []
    n = len(df)
    for col in df.columns:
        s = df[col]
        null_count = int(s.isna().sum())
        try:
            distinct = int(s.nunique(dropna=True))
        except TypeError:
            distinct = int(s.astype(str).nunique(dropna=True))
        examples = [str(x)[:80] for x in s.dropna().head(3).tolist()]
        rows.append(
            {
                "name": col,
                "dtype": str(s.dtype),
                "null_count": null_count,
                "null_share": round(null_count / n, 4) if n else 0,
                "distinct": distinct,
                "examples": examples,
                "sentinels": sentinels_in_series(s),
            }
        )
    return rows


def candidate_keys(df: pd.DataFrame) -> list[list[str]]:
    n = len(df)
    if n == 0:
        return []
    singles = []
    for col in df.columns:
        s = df[col]
        try:
            d = int(s.nunique(dropna=True))
        except TypeError:
            d = int(s.astype(str).nunique(dropna=True))
        if int(s.isna().sum()) == 0 and d == n:
            singles.append([col])
    return singles[:10]


def dup_row_count(df: pd.DataFrame) -> int:
    hashable = [c for c in df.columns if df[c].map(lambda x: isinstance(x, (list, dict))).sum() == 0]
    if not hashable:
        return 0
    return int(df[hashable].duplicated().sum())


def profile_table(df: pd.DataFrame, grain: str | None = None) -> dict[str, Any]:
    n, c = df.shape
    dup = dup_row_count(df)
    keys = candidate_keys(df)
    numeric_cols: list[str] = []
    for col in df.columns:
        s = pd.to_numeric(df[col], errors="coerce")
        if s.notna().sum() >= max(3, n // 10) and s.dtype.kind in "iuf":
            numeric_cols.append(col)
    outliers: dict[str, dict[str, int]] = {}
    for col in numeric_cols[:20]:
        outliers[col] = {
            "iqr": iqr_outlier_count(df[col]),
            "robust_z": robust_z_outlier_count(df[col]),
        }
    return {
        "rows": n,
        "columns": c,
        "duplicate_rows": {"count": dup, "share": round(dup / n, 4) if n else 0},
        "grain_asserted": grain,
        "candidate_keys": keys,
        "columns_detail": column_dictionary(df),
        "outliers": outliers,
    }


def extract_tables(root: dict[str, Any]) -> dict[str, pd.DataFrame]:
    tables: dict[str, pd.DataFrame] = {}

    meta = {k: v for k, v in root.items() if not isinstance(v, (dict, list)) or k in ("CaseId", "Status", "ResultCode")}
    tables["action_result_metadata"] = pd.DataFrame([meta])

    for src_key, table_name in (
        ("TargetedEntitiesJsonObject", "targeted_entities"),
        ("ResultEntitiesJsonObject", "result_entities"),
    ):
        parsed = parse_embedded_json(root.get(src_key))
        if isinstance(parsed, list):
            df = list_to_df(parsed, table_name)
            if df is not None:
                tables[table_name] = df

    rjo = parse_embedded_json(root.get("ResultJsonObject"))
    if isinstance(rjo, dict):
        raw = parse_embedded_json(rjo.get("JsonResult", {}).get("RawJson"))
        if isinstance(raw, dict):
            for key, name in (
                ("entities", "case_entities"),
                ("entityCards", "entity_cards"),
                ("alertCards", "alert_cards"),
                ("activities", "activities"),
                ("insights", "insights"),
                ("products", "products"),
            ):
                val = raw.get(key)
                if isinstance(val, list) and val:
                    df = list_to_df(val, name)
                    if df is not None:
                        tables[name] = df

    return tables


def rank_flags(tables: dict[str, pd.DataFrame], root: dict[str, Any]) -> list[dict[str, Any]]:
    flags: list[dict[str, Any]] = []
    file_bytes = DEFAULT_INPUT.stat().st_size if DEFAULT_INPUT.exists() else 0

    if file_bytes > 200_000:
        flags.append(
            {
                "severity": "low",
                "columns": ["(file)"],
                "finding": "Large nested JSON envelope; tabular data lives in embedded strings",
                "evidence": f"{file_bytes:,} bytes; parse required before analysis",
                "fix": "Extract tables via this profile script before ad-hoc stats",
                "affects": "manual pandas loading",
            }
        )

    for name, df in tables.items():
        if "id" in df.columns and df["id"].notna().all() and df["id"].nunique() == len(df):
            pass
        dup = dup_row_count(df)
        if dup and name in ("case_entities", "activities"):
            flags.append(
                {
                    "severity": "high",
                    "columns": ["*"],
                    "finding": f"Fully duplicated rows in `{name}`",
                    "evidence": f"{dup:,} row(s), {dup/len(df):.1%} of {len(df):,}",
                    "fix": "Investigate export or dedupe before counts",
                    "affects": f"{name} aggregations",
                }
            )
        for col_detail in column_dictionary(df):
            if col_detail["null_share"] >= 0.5 and col_detail["distinct"] > 1:
                flags.append(
                    {
                        "severity": "medium",
                        "columns": [col_detail["name"]],
                        "finding": f">50% null in `{name}`",
                        "evidence": f"{col_detail['null_share']:.1%} null ({col_detail['null_count']:,} rows)",
                        "fix": "Exclude or impute explicitly",
                        "affects": f"{name}.{col_detail['name']}",
                    }
                )
            if col_detail["sentinels"]:
                flags.append(
                    {
                        "severity": "high",
                        "columns": [col_detail["name"]],
                        "finding": f"Possible sentinels in `{name}`",
                        "evidence": str(col_detail["sentinels"])[:120],
                        "fix": "Map sentinels to null before numeric stats",
                        "affects": f"{name}.{col_detail['name']}",
                    }
                )

    if root.get("AlertDisplayName") is None:
        flags.append(
            {
                "severity": "low",
                "columns": ["AlertDisplayName"],
                "finding": "Alert display name is null on envelope",
                "evidence": "1/1 null at root",
                "fix": "Use `Message` or nested alertCards.name",
                "affects": "root-level labeling",
            }
        )

    severity_order = {"blocker": 0, "high": 1, "medium": 2, "low": 3}
    flags.sort(key=lambda f: severity_order.get(f["severity"], 9))
    return flags[:40]


def datetime_coverage(df: pd.DataFrame, cols: list[str]) -> list[dict[str, Any]]:
    out = []
    for col in cols:
        if col not in df.columns:
            continue
        parsed = pd.to_datetime(df[col], unit="ms", errors="coerce", utc=True)
        if parsed.notna().sum() < 3:
            parsed = pd.to_datetime(df[col], errors="coerce", utc=True)
        valid = parsed.dropna()
        if valid.empty:
            continue
        out.append(
            {
                "column": col,
                "min": valid.min().isoformat(),
                "max": valid.max().isoformat(),
                "span_days": (valid.max() - valid.min()).days,
                "unparseable": int(parsed.isna().sum() - (len(df) - valid.shape[0])),
            }
        )
    return out


def md_table(flags: list[dict[str, Any]]) -> str:
    lines = [
        "| Severity | Column(s) | Finding | Evidence | Recommended fix | Affects |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for f in flags[:25]:
        lines.append(
            f"| {f['severity']} | {f['columns']} | {f['finding']} | {f['evidence']} | {f['fix']} | {f['affects']} |"
        )
    if not flags:
        lines.append("| — | — | No ranked flags | — | — | — |")
    return "\n".join(lines)


def main() -> None:
    input_path = DEFAULT_INPUT
    if not input_path.exists():
        raise SystemExit(f"Input not found: {input_path}")

    root = load_root(input_path)
    tables = extract_tables(root)
    flags = rank_flags(tables, root)

    table_profiles = {}
    for name, df in tables.items():
        grain = {
            "activities": "one row per case activity event",
            "case_entities": "one row per entity on case",
            "insights": "one row per insight",
            "action_result_metadata": "one row per action result export",
        }.get(name)
        table_profiles[name] = profile_table(df, grain)

    activities = tables.get("activities")
    dt_cov = []
    if activities is not None:
        dt_cov = datetime_coverage(
            activities, ["createTime", "updateTime", "creationTimeUnixTimeInMs", "modificationTimeUnixTimeInMs"]
        )

    summary = {
        "file": str(input_path),
        "profile_scope": {"mode": "complete", "sample_rows": None, "sampled_fraction": 1.0, "method": "full_load"},
        "bytes": input_path.stat().st_size,
        "root_record": {
            "ResultName": root.get("ResultName"),
            "CaseId": root.get("CaseId"),
            "ExecutingUser": root.get("ExecutingUser"),
            "Integration": root.get("Integration"),
            "IntegrationInstanceName": root.get("IntegrationInstanceName"),
            "Message": root.get("Message"),
            "CreationTimeUnixTimeInMs": root.get("CreationTimeUnixTimeInMs"),
        },
        "tables": {k: {"rows": v["rows"], "columns": v["columns"]} for k, v in table_profiles.items()},
        "table_profiles": table_profiles,
        "datetime_coverage": dt_cov,
        "flags": flags,
        "analysis_plan": {
            "usable": ["activities", "case_entities", "insights", "alert_cards"],
            "needs_cleaning": ["targeted_entities", "result_entities"],
            "unusable": [],
            "notes": "Prefer nested case RawJson tables over root envelope strings.",
        },
    }

    OUT_JSON.write_text(json.dumps(summary, indent=2, default=str) + "\n", encoding="utf-8")

    gen = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    case_name = ""
    try:
        raw = parse_embedded_json(parse_embedded_json(root["ResultJsonObject"])["JsonResult"]["RawJson"])
        case_name = raw.get("name") or raw.get("displayName") or ""
    except (KeyError, TypeError, json.JSONDecodeError):
        pass

    md = [
        f"# Dataset profile — {input_path.name}",
        "Scope: complete · Single SOAR `GetActionResultsById` JSON export",
        f"Generated: {gen} · Script: profile/profile_resources_get_action_results_by_id.py",
        "",
        "## 1. Verdict",
        f"This file is one **action result** (ResultName: `{root.get('ResultName')}`) for CaseId **{root.get('CaseId')}** "
        f"with embedded case JSON. The actionable tables are **`activities`** ({table_profiles.get('activities', {}).get('rows', 0):,} rows), "
        f"**`case_entities`** ({table_profiles.get('case_entities', {}).get('rows', 0):,}), and **`insights`** ({table_profiles.get('insights', {}).get('rows', 0):,}). "
        f"Root-level string fields hold large JSON blobs; do not treat the file as a flat table.",
    ]
    if case_name:
        md.append(f"Embedded case: **{case_name[:120]}**")
    md.extend(["", "## 2. Ranked data-quality flags", md_table(flags), "", "## 3. Shape and structure", ""])

    for name, prof in table_profiles.items():
        md.append(f"- **{name}**: {prof['rows']:,} rows × {prof['columns']} columns; duplicates {prof['duplicate_rows']['count']:,}")

    md.extend(["", "## 4. Column dictionary (per table, abbreviated)", ""])
    for name, prof in table_profiles.items():
        md.append(f"### `{name}`")
        md.append("| Column | dtype | % null | distinct | examples |")
        md.append("| --- | --- | ---: | ---: | --- |")
        for col in prof["columns_detail"][:15]:
            ex = ", ".join(col["examples"][:2]).replace("|", "\\|")
            md.append(
                f"| `{col['name']}` | {col['dtype']} | {col['null_share']*100:.1f}% | {col['distinct']:,} | {ex} |"
            )
        if len(prof["columns_detail"]) > 15:
            md.append(f"| … | | | | {len(prof['columns_detail']) - 15} more columns |")
        md.append("")

    md.extend(["## 8. Date coverage (activities)", ""])
    if dt_cov:
        for d in dt_cov:
            md.append(f"- `{d['column']}`: {d['min']} → {d['max']} ({d['span_days']} day span)")
    else:
        md.append("No parseable activity timestamps found.")

    md.extend(
        [
            "",
            "## 11. Recommended analysis plan",
            "- **Usable as-is:** `activities`, `case_entities`, `insights`, `alert_cards` after extraction",
            "- **Usable after cleaning:** entity lists with nested `Properties` / `fields` (flatten first)",
            "- **Not usable as flat CSV:** root `ResultJsonObject` string without parsing",
            "- **First fix:** Run this script to materialize tables, then profile target lists only",
        ]
    )

    OUT_MD.write_text("\n".join(md) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_MD.name} and {OUT_JSON.name}")


if __name__ == "__main__":
    main()