#!/usr/bin/env python3
"""Cursor `stop` hook: persist queued case records after the agent turn ends.

Runs on desktop and Cloud Agents. Exits 0 with `{}` when there is nothing to
do. Only when a queued record is rejected does it return a single
followup_message so the agent can fix and resubmit it.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from caseintel.config import load_config  # noqa: E402
from caseintel.memory import Memory  # noqa: E402


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except Exception:
        payload = {}
    out = {}
    try:
        cfg = load_config()
        inbox = cfg.data_dir / "inbox"
        if cfg.get("enabled") and inbox.is_dir() and any(inbox.glob("*.json")):
            result = Memory(cfg).drain_inbox()
            rejected = [r for r in result["results"] if r["status"] == "rejected"]
            if rejected and int(payload.get("loop_count") or 0) == 0:
                lines = [f"- case {r.get('case_id') or r['file']}: {'; '.join(r.get('errors') or [])}"
                         for r in rejected]
                out["followup_message"] = (
                    "SOC case memory rejected queued case record(s); nothing was stored for them:\n"
                    + "\n".join(lines)
                    + "\nFix the record(s) and resubmit with "
                    "`python3 .cursor/case-intelligence/case_memory.py update <file>`, or ignore if not needed."
                )
    except Exception as exc:
        print(f"case memory stop hook: {type(exc).__name__}: {exc}", file=sys.stderr)
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
