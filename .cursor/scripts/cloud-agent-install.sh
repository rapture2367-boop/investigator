#!/usr/bin/env bash
set -euo pipefail

[ ! -d '/agent/repos/investigator' ] || cd '/agent/repos/investigator' || exit $?

test -f README.md
test -f requirements.txt
git rev-parse --is-inside-work-tree >/dev/null

if ! python3 -c "import venv" 2>/dev/null; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv
fi

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt

.venv/bin/python -c "import numpy, pandas, pyarrow, openpyxl"

echo "investigator ready at $(git rev-parse --short HEAD) on branch $(git branch --show-current)"