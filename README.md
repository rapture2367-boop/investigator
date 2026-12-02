# investigator

Repository for Cloud Agent **data investigation** workflows. The main capability is **dataset profiling**: shape, types, missingness, keys, outliers, and data-quality flags before any deeper analysis.

See [AGENTS.md](./AGENTS.md) for agent instructions. Profiling follows the `dataset-profiling` skill.

## Quick start

```bash
bash .cursor/scripts/cloud-agent-install.sh
.venv/bin/python profile/profile_sample_patients.py
```

Outputs land in `profile/` (markdown report + JSON summary).