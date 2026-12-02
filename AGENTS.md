# investigator

Cloud Agents working in this repository treat **dataset profiling** as the default first step whenever tabular data is in scope.

## Primary skill: dataset profiling

When the user uploads or points at CSV, TSV, XLSX, JSON, JSONL, or Parquet files, names a warehouse table, or asks about data quality, missingness, duplicates, outliers, join keys, or “what’s in this data”:

1. **Read and follow** the `dataset-profiling` skill (`/cursor/stores/user/skills/dataset-profiling/SKILL.md`) in full before substantive analysis.
2. **Profile first, analyze second** — do not run models, regressions, or aggregations on datasets that have not been profiled in this session unless the user explicitly skips profiling.
3. **Deliverables** (per the skill): `profile/<slug>_profile.md`, `profile/<slug>_profile.json`, and `profile/profile_<slug>.py` (or `.sql` for warehouse sources). Default output directory: `profile/` at the repository root.

## Runtime

- Install creates a local virtualenv at `.venv` with pandas, numpy, pyarrow, and openpyxl.
- Run profiling scripts with `.venv/bin/python` from the repository root.

## Example data

- `examples/sample_patients.csv` — small synthetic file for smoke tests and demos.

## Boundaries

- Profiling is read-only; never overwrite the user’s source files.
- Chart-heavy deliverables and cleaning/transform pipelines are out of scope unless the user asks after the profile is complete.