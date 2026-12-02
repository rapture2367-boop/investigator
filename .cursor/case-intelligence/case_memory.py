#!/usr/bin/env python3
"""SOC case memory CLI. Run with --help, or see README.md in this directory."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from caseintel.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
