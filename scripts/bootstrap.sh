#!/usr/bin/env bash
# Create the two project-local virtualenvs. Nothing is installed globally.
#   .venv                  sigma-cli + backends, ruff, pytest
#   .tools/zircolite-venv  Zircolite (needs pySigma<3, so it is kept isolated)
set -euo pipefail

ZIRCOLITE_TAG="v4.9.0"
PYTHON="${PYTHON:-python3}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "==> sigma toolchain venv (.venv)"
[ -d .venv ] || "$PYTHON" -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -e ".[dev]"

echo "==> Zircolite ${ZIRCOLITE_TAG} (.tools/zircolite)"
if [ ! -d .tools/zircolite ]; then
  git -c advice.detachedHead=false clone -q --depth 1 --branch "$ZIRCOLITE_TAG" \
    https://github.com/wagga40/Zircolite.git .tools/zircolite
fi
[ -d .tools/zircolite-venv ] || "$PYTHON" -m venv .tools/zircolite-venv
.tools/zircolite-venv/bin/pip install -q --upgrade pip
.tools/zircolite-venv/bin/pip install -q -r requirements-zircolite.txt

echo "==> done: $(.venv/bin/sigma version | head -1) / Zircolite ${ZIRCOLITE_TAG}"
