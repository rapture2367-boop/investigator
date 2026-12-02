---
name: soc-case-memory
description: Persistent SOC case memory. Use when starting or finishing a security alert/case investigation to look up prior cases, recurring alerts, related cases and historical verdicts, and to store the completed case record. Also for memory maintenance (corrections, deletion, retention, rebuild, backup).
---

# SOC case memory

Local, persistent memory of completed investigations at `.cursor/case-intelligence/`. It survives restarts, new chats and task switches because it is plain files in the workspace. It is deterministic, has no network access, and makes no AI calls.

Interfaces (same functions):
- CLI: `python3 .cursor/case-intelligence/case_memory.py <command>`. Works everywhere, including Cloud Agents. Add `--json` for machine output.
- MCP tools (desktop, server `soc-case-memory` in `.cursor/mcp.json`): `SEARCH_CASE_HISTORY`, `FIND_RECURRING_ALERTS`, `GET_CASE_DETAILS`, `GET_RELATED_CASES`, `GET_ALERT_FREQUENCY`, `GET_HISTORICAL_VERDICTS`, `UPDATE_CASE_MEMORY`, `REBUILD_MEMORY_INDEX`.

## Rules for using history

1. History is optional context. The current verdict comes only from current evidence.
2. Never close or suppress an alert because it appeared before, and never copy a prior verdict.
3. A shared detection name (`detection-only` match) does not mean identical activity.
4. `REASSESS_CHANGED_EVIDENCE`: the alert matches a prior benign/false-positive case but has artifacts that case did not have (listed under `new in current`). Investigate those artifacts specifically.
5. `PRIOR_MALICIOUS`: related history has malicious or suspicious verdicts. Check whether the same activity is present now.
6. `CONFLICTING_HISTORY`: prior verdicts disagree. Report both sides.
7. Say in the report which statements come from history ("previously seen in case X, judged benign/confirmed on DATE") and keep them apart from current findings.

## Workflow

### 1. Start: one lookup

Use only identifiers already in hand (case ID, detection name and provider, host, hashes, process path, command line, parent process path (`--parent-path`), IPs, domains, URLs, user). Do not add investigation steps just to feed the lookup.

```bash
python3 .cursor/case-intelligence/case_memory.py lookup \
  --case-id 4242 --source-system google-secops \
  --detection "Suspicious PowerShell Download Cradle" --provider "CrowdStrike Falcon" \
  --host WS01 --hash <sha256> --process-path 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' \
  --domain updates.example.com
```

For a Google SecOps case export, run the `google-secops-case-json` deduper first, then pass `--from-secops deduped.json`. To see the draft record it builds, run `extract-secops deduped.json`.

Output is bounded: by default 5 matches, about 25 tokens for a miss and 200-500 for a hit. Match types, strongest first:

| match | meaning |
| --- | --- |
| `same-case` | this case ID was investigated before |
| `exact` | same detection, same device, same activity artifacts. "current alert lacks N attribute(s)" means the current alert has fewer attributes, all present in the prior case |
| `behavioral` | same detection and activity (paths and command lines generalized), on another device or user |
| `shared-indicator` | shares a hash, domain, IP, URL or path; detection may differ |
| `related` | explicitly linked via `related_case_ids` |
| `same-context` | only the host or user is shared |
| `detection-only` | same rule only; weakest |

`recurrence` lines give occurrences, unique devices and users, first and last seen, and the verdict tally per fingerprint level.

If the lookup prints `unavailable`, `empty` or `no prior cases match`, continue normally. Lookups never block an investigation.

### 2. During: only when relevant

- `case --case-id X --source-system S [--fields verdict,evidence_supporting]`: details of one prior case
- `related --case-id X --source-system S`: cases linked to a stored case
- `verdicts --case-id X --source-system S`: verdict history of one case. Or pass alert attributes (`--detection`, `--hash`...) for verdict tallies by fingerprint. Reads only small index files.
- `frequency` (same arguments): occurrence statistics
- `recurring [--level behavioral] [--text "rule name"]`: noisiest repeating alerts

### 3. Finish: store the completed case once

Write the record to a temporary file, then run `update`:

```bash
python3 .cursor/case-intelligence/case_memory.py update /tmp/case-4242.json
```

Add `--defer` to only queue it. The `stop` hook then persists it after the turn, keeping it off the inference path.

Record schema. Include only verified values and omit anything unknown. Unknown fields are rejected.

```json
{
  "case_id": "4242",
  "source_system": "google-secops",
  "investigation_status": "completed",
  "investigation_date": "2026-12-02T13:00:00Z",
  "detection": {"name": "<exact provider rule name>", "source": "<provider>", "rule_id": "...", "alert_ids": ["..."], "severity": "high"},
  "devices": [{"hostname": "WS01", "device_id": "...", "os": "Windows 11"}],
  "users": ["CORP\\jdoe"],
  "files": [{"name": "a.ps1", "path": "C:\\...\\a.ps1", "sha256": "...", "sha1": "...", "md5": "..."}],
  "processes": [{"name": "...", "path": "...", "command_line": "...", "sha256": "...", "parent_name": "...", "parent_path": "...", "parent_command_line": "..."}],
  "network": [{"type": "domain|ip|url", "value": "...", "direction": "outbound", "port": 443}],
  "mitre": ["T1059.001"],
  "behavior_tags": ["download-cradle", "hidden-window"],
  "verdict": "malicious|suspicious|benign|false_positive|inconclusive",
  "certainty": "confirmed|likely|possible|inconclusive",
  "confidence": "high|medium|low",
  "evidence_supporting": ["short verified facts"],
  "evidence_contradicting": ["short verified facts that argue against the verdict"],
  "analyst_conclusion": "1-3 sentences",
  "related_case_ids": ["4100"],
  "analyst": "optional name"
}
```

- `investigation_status: "completed"` requires `verdict` and `certainty`. An `inconclusive` verdict requires `inconclusive` certainty.
- `incomplete` records are stored without any verdict. If completion is not established, use `incomplete`.
- `network` may also be `{"ips": [], "domains": [], "urls": []}`. `devices` may be a list of hostnames.
- Lists and text are capped (15 evidence items, 600 characters each). Never paste transcripts or raw logs.
- Secrets (passwords, tokens, keys) are redacted automatically. Users are stored as salted hashes by default (`privacy.user_identity`).

Results:
- `created` or `updated`: stored. The output shows recurrence and linked cases.
- `duplicate`: identical record already stored. Statistics are unchanged.
- `rejected`: read the error. For example, an alert ID already stored on another case, or an incomplete record replacing a completed verdict.
- `queued`: memory was busy. The stop hook stores it later.

Updating the same case ID replaces the record, never the history: verdict changes go to verdict history, and record revisions are listed in `history`.

## Maintenance

| task | command |
| --- | --- |
| correct a verdict (reason required, old verdict kept) | `correct --case-id X --source-system S --verdict benign --certainty likely --reason "..."` |
| delete a case | `delete --case-id X --source-system S --reason "..." --confirm` |
| retention (`retention_days` in config) | `prune` (dry run), `prune --confirm` |
| integrity check / repair | `validate`, `validate --repair` |
| rebuild indexes | `rebuild` |
| backup / restore | `backup`, `restore <archive> --confirm` |
| export / import | `export exports/mem.jsonl.gz`, `import <file>` |
| process queued records now | `drain-inbox` |
| status | `status` |

Configuration and design: `.cursor/case-intelligence/README.md`.
