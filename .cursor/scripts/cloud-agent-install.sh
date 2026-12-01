#!/usr/bin/env bash
set -euo pipefail

[ ! -d '/agent/repos/investigator' ] || cd '/agent/repos/investigator' || exit $?

test -f README.md
git rev-parse --is-inside-work-tree >/dev/null

echo "investigator ready at $(git rev-parse --short HEAD) on branch $(git branch --show-current)"