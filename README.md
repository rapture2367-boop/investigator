# investigator

Cloud Agent workspace for **Google SecOps case investigation**:

- **secops-cases** — SOAR case lifecycle via MCP (installed under [.cursor/skills/secops-cases](.cursor/skills/secops-cases/SKILL.md))
- **dataset-profiling** — tabular / export data quality (`profile/`)
- **google-secops-case-json** — dedupe and explain on-disk case JSON exports

See [AGENTS.md](./AGENTS.md) for which skill to use when.

## Quick start

```bash
bash .cursor/scripts/cloud-agent-install.sh
.venv/bin/python profile/profile_sample_patients.py
```

Outputs land in `profile/` (markdown report + JSON summary).