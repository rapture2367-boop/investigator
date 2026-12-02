# SOC Case Intelligence (persistent case memory)

Agent-level long-term memory for SOC investigations. It remembers completed cases, fingerprints alerts so it can recognize recurring and related activity, and returns small, bounded historical context when a new investigation starts. It changes no application code.

- Standard library Python 3.9+ only. No dependencies, no network calls, no AI inference.
- Case records are the source of truth. Every index is derived from them and rebuildable.
- Reads are lock-free and bounded. Writes are serialized, journaled, atomic and idempotent.

## How it plugs into the agent

| Piece | File | Runs where | Purpose |
| --- | --- | --- | --- |
| Always-applied rule | `.cursor/rules/soc-case-memory.mdc` | every agent | about 330 tokens: when to look up and store, plus the historical-intelligence rules |
| Skill | `.cursor/skills/soc-case-memory/SKILL.md` | loaded on demand | full workflow, record schema, maintenance |
| CLI | `case_memory.py` | everywhere (desktop, CLI, Cloud Agents, hooks) | all capabilities |
| MCP server | `mcp_server.py`, registered in `.cursor/mcp.json` | desktop | the 8 named tools |
| `stop` hook | `hooks/stop.py`, registered in `.cursor/hooks.json` | desktop and Cloud Agents | persists queued completion records after each turn |
| `sessionStart` hook | `hooks/session_start.py` | desktop only | one status line (case count); reads only `index.json` |

What the documentation guarantees, and the design choice each fact drove:

- `stop` hooks run on desktop and Cloud Agents and may return a `followup_message`. The stop hook drains `inbox/` and replies only when a queued record was rejected (`loop_limit: 1`).
- `sessionStart` can add `additional_context`, but Cloud Agents do not run it. It is used only for a status line; nothing depends on it.
- `beforeSubmitPrompt` cannot inject context. That is why "automatic retrieval" is one explicit lookup at investigation start, required by the rule. The lookup is a single cheap call, not a per-step tool.
- A repo's `.cursor/mcp.json` is documented for desktop but not for Cloud Agents. The CLI is the universal interface; MCP is a convenience.

No hook knows when an investigation is finished, so completion is explicit. The agent submits a record with `investigation_status: "completed"`, either directly (`update`) or queued (`update --defer`, persisted by the stop hook). Records without established completion are stored with no verdict.

## Capabilities

| Capability | CLI | MCP tool | Reads |
| --- | --- | --- | --- |
| SEARCH_CASE_HISTORY | `lookup` | `SEARCH_CASE_HISTORY` | 3 fingerprint aggregates, up to 24 entity aggregates, up to 5 case files (only to diff prior benign cases) |
| FIND_RECURRING_ALERTS | `recurring` | `FIND_RECURRING_ALERTS` | `recurring-alerts/summary.json` |
| GET_CASE_DETAILS | `case` | `GET_CASE_DETAILS` | 1 case file |
| GET_RELATED_CASES | `related` | `GET_RELATED_CASES` | the case, its aggregates, backlinks |
| GET_ALERT_FREQUENCY | `frequency` | `GET_ALERT_FREQUENCY` | fingerprint aggregates |
| GET_HISTORICAL_VERDICTS | `verdicts` | `GET_HISTORICAL_VERDICTS` | verdict-history or aggregates; never case files |
| UPDATE_CASE_MEMORY | `update` | `UPDATE_CASE_MEMORY` | write path |
| REBUILD_MEMORY_INDEX | `rebuild` | `REBUILD_MEMORY_INDEX` | all case files (offline) |

Management commands: `correct`, `delete`, `prune`, `validate [--repair]`, `backup`, `restore`, `export`, `import`, `drain-inbox`, `status`, `init`, `extract-secops`.

## Layout

```
.cursor/case-intelligence/
  README.md  memory-config.json  case_memory.py  mcp_server.py   (committed)
  caseintel/  hooks/  tests/                                    (committed)
  index.json                       manifest: schema, counts, timestamps            (data, git-ignored)
  catalog.jsonl                    append-only compact catalog, latest line wins
  cases/<s>/<key>.json             case record + fingerprints + revision history + integrity hash
  verdict-history/<s>/<key>.jsonl  append-only verdict events (never overwritten)
  alert-fingerprints/<level>/<s>/<fp>.json            small read-side aggregate
  alert-fingerprints/<level>/<s>/<fp>.postings.json   full case map (write side only)
  entities/<type>/<s>/<h>.json / .postings.json       inverted index (hashes, IPs, domains, URLs, paths, hosts, users, alert ids)
  recurring-alerts/summary.json    fingerprints with at least min_occurrences cases
  journal/ inbox/ quarantine/ backups/ audit.jsonl .salt .lock
```

`<s>` is a two-hex-character shard, so directories stay small at large scale. Entity file names are hashes of the value, so hostnames and users do not appear in paths. All data files are created with mode 0600 and directories with 0700. The data is git-ignored by `.gitignore` in this folder.

## Fingerprints

| Level | Inputs | Use |
| --- | --- | --- |
| exact | detection provider and name, device identity, exact artifacts (hashes, normalized paths, command lines, network indicators, behavior tags) | essentially identical alert |
| behavioral | detection plus generalized artifacts: user-profile segments, GUIDs, long hex and number runs replaced; no device, user or time | same activity elsewhere |
| detection | provider and detection name | same rule fired |

`exact` and `behavioral` require at least one activity artifact. A detection name alone can only produce a `detection-only` match, which is reported as such.

Recurrence statistics per fingerprint (occurrences, first and last seen, unique devices and users, verdict tally) are computed from the postings map, which is keyed by case. Re-processing a case therefore cannot inflate counts. An alert ID already stored on a different case is rejected unless `--allow-shared-alerts` is passed, for example for merged cases.

## Write path (UPDATE_CASE_MEMORY)

1. Validate strictly: unknown fields rejected, hashes, IPs, domains and MITRE IDs checked, text capped. Secrets redacted, users hashed.
2. Take the lock (bounded wait). On timeout, queue to `inbox/` and return `queued`; never block the investigation.
3. Replay any leftover journal entries (crash recovery).
4. Same case and same content returns `duplicate` with no writes. Same case with new content returns `updated`: a new revision, and any verdict change is appended to verdict history with the previous value. An incomplete record cannot replace a completed verdict; use `correct`.
5. Compute fingerprints. Link related cases (exact, behavioral, shared indicators) into `auto_related`.
6. Write the journal entry (fsync), then the case file (fsync), the verdict event, postings and aggregates, the recurring summary, the catalog line and the manifest. Delete the journal entry.

Every step is idempotent, so replaying a journal entry after a crash converges to the same state.

## Read path (SEARCH_CASE_HISTORY)

Deterministic and bounded. It computes the query's fingerprints and entities, reads only the small aggregate files (each holds the 50 most recent postings), scores candidates (exact 100, behavioral 60, hash 40, URL 30, domain 25, IP 20 and so on), and returns the top N (default 5).

Alerts often carry fewer attributes than the completed case (for example no parent process), so their fingerprints differ even when the activity is identical. For top candidates that share only the detection fingerprint, the lookup opens the prior case file and compares artifacts. If every current artifact is in that case, and they cover at least half of its artifacts, the match is promoted to `exact` (same device) or `behavioral`, and the output says how many attributes the current alert lacks. A lone hash under the same rule stays a `shared-indicator`.

For prior benign or false-positive cases that share the detection but not the activity, it lists the artifacts (generalized, so user-profile differences do not count) present now but absent then. That list is the `REASSESS_CHANGED_EVIDENCE` flag. Both steps share one budget of 5 case-file reads. A time budget (default 1.5 s) cuts the lookup short rather than stall. Corrupt or unreadable index files are skipped with a warning. Any failure returns `unavailable` with exit code 0.

## Configuration (`memory-config.json`)

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | true | false makes every read return `unavailable` |
| `data_dir` | `.` | relative to this folder. Env `CASE_INTEL_DATA_DIR` overrides it. It must stay inside the workspace unless `allow_data_dir_outside_workspace` is true |
| `retention_days` | 730 | used by `prune`; null keeps cases forever |
| `lookup.*` | 5 results, 24 entity reads, 1500 ms budget, 5 diff reads | retrieval bounds |
| `recurrence.min_occurrences` | 2 | threshold for the recurring summary |
| `write.lock_timeout_s` / `fsync` / `keep_backups` | 5 / true / 10 | durability and concurrency |
| `limits.*` | | caps on lists and text |
| `privacy.user_identity` | `hash` | `hash` (salted HMAC; still countable and searchable), `plain`, or `omit` |
| `privacy.redact_secrets` | true | strip passwords, tokens and keys from all text |

### Cloud Agents and persistence

On a desktop workspace, the memory persists in the workspace folder across Cursor restarts and new chats. A Cloud Agent VM is recreated per run, so its workspace files do not carry over. For cloud runs, point `data_dir` at a persistent location you control, for example a mounted store path, and set `allow_data_dir_outside_workspace: true`. Do not commit case data to git.

## Security

- No network access. Case history is only shown to the model through bounded lookup output that the agent asks for.
- Secrets are redacted before storage. Users are hashed by default. Evidence fields are short summaries, never transcripts.
- Data stays inside the workspace by default. `export` refuses paths outside it without `--allow-outside-workspace`. Archive restore rejects unsafe or unexpected members.
- `audit.jsonl` records operations (update, correct, delete, prune, rebuild, restore) without case content.

## Tests and benchmark

```bash
cd .cursor/case-intelligence/tests
python3 -m unittest -v test_acceptance test_management
python3 bench.py --cases 10000 --out bench.json
```

Measured with 10,000 synthetic cases, fsync on, Python 3.12 (`bench.py`):

| Metric | Result |
| --- | --- |
| Hook, CLI or MCP startup | about 40-45 ms, unchanged between empty memory and 10,000 cases (bare interpreter 8 ms) |
| Lookup, exact or behavioral hit | p50 0.9 ms, p95 1.2 ms; 7-12 files, about 30 KB read |
| Lookup, miss | 0.16 ms, 0 files read |
| Update (store a case) | p50 8 ms, p95 14 ms; about 25 small files written |
| Lookup plus update per investigation | p50 12 ms, p95 20 ms |
| Context tokens | miss 23; hit p50 about 420-460; always-applied rule 325; sessionStart line 38 |
| Rebuild all indexes | 8.8 s |
| Disk | 86 MB total; 2.5 KB per case file |

`test_acceptance.py` covers the nine acceptance scenarios. "Restart" and "new session" are separate OS processes for the CLI, hooks and MCP server.
