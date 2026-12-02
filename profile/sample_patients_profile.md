# Dataset profile — sample_patients.csv
Scope: complete
Generated: 2026-12-02 11:53 UTC · Script: profile/profile_sample_patients.py

## 1. Verdict
Synthetic patient visits (6 rows, 5 columns). Grain is one row per visit; grain check fails (1 duplicate groups).

## 2. Ranked data-quality flags
| Severity | Column(s) | Finding | Evidence | Recommended fix | Affects |
| --- | --- | --- | --- | --- | --- |
| blocker | ['age'] | -1 used as missing sentinel | 1 row(s) | map -1 to null before any mean | age statistics |
| high | ['*'] | fully duplicated rows | 1 row(s), 16.7% of rows | drop_duplicates or investigate source export | row counts |

## 3. Shape and structure
- Rows: 6
- Columns: 5

## 7. Keys and duplicates
- Fully duplicated rows: 1
- Groups with duplicate (patient_id, visit_date): 1

## 11. Recommended analysis plan
- **Usable after cleaning:** `age` (remap -1), dedupe identical rows
- **Usable as-is:** `site_id`, `outcome`
