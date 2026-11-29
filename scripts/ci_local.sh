#!/usr/bin/env bash
# Run the same sequence as .github/workflows/ci.yml, locally. Stops at the first failure.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PATH="$ROOT/.venv/bin:$PATH"

step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }

step "1/6 ruff";          ruff check scripts && ruff format --check scripts
step "2/6 pytest";        pytest -q
step "3/6 sigma check";   sigma check --fail-on-error --fail-on-issues rules/
step "4/6 convert";       ./scripts/convert.sh
step "5/6 fixture tests"; python scripts/run_tests.py
step "6/6 coverage";      python scripts/coverage.py --update-readme README.md
printf '\n\033[1;32mAll CI steps passed.\033[0m\n'
