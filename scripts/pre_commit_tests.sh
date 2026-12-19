#!/bin/sh
# AGEViz unit-test gate used by the pre-commit local hook (and by hand).
# Resolves a python that has pytest: repo venv, sibling checkout venv, then PATH.
ROOT="$(git rev-parse --show-toplevel)"
for PY in "$ROOT/.venv/bin/python" "${AGEVIZ_PYTHON:-}" "$HOME/workspace/ageviz/.venv/bin/python" "$(command -v python3)"; do
  [ -n "$PY" ] && [ -x "$PY" ] && exec "$PY" -m pytest tests/ -q
done
echo "pre-commit: no python with pytest found (set AGEVIZ_PYTHON)" >&2
exit 1
