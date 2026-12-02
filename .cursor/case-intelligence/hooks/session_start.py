#!/usr/bin/env python3
"""Cursor `sessionStart` hook (desktop; not run by Cloud Agents).

Adds one short status line to the session. Reads only index.json, never case data.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from caseintel.config import load_config  # noqa: E402
from caseintel.memory import Memory  # noqa: E402


def main() -> int:
    try:
        json.load(sys.stdin)
    except Exception:
        pass
    out = {}
    try:
        status = Memory(load_config()).status()
        if status.get("enabled"):
            text = (f"SOC case memory: {status.get('cases', 0)} stored case(s). For SOC investigations follow the "
                    "soc-case-memory skill; historical matches are context, never current evidence.")
            if status.get("status") == "degraded":
                text += " Memory index is damaged; run `case_memory.py validate --repair`."
            if status.get("journal_pending"):
                text += " An interrupted write is pending; the next write replays it."
            out["additional_context"] = text
    except Exception as exc:
        print(f"case memory sessionStart hook: {type(exc).__name__}: {exc}", file=sys.stderr)
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
