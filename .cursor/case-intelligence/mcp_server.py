#!/usr/bin/env python3
"""Stdio MCP server exposing the case memory tools. Registered in .cursor/mcp.json."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from caseintel.mcp import serve  # noqa: E402

if __name__ == "__main__":
    sys.exit(serve())
