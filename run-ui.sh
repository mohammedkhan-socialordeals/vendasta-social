#!/usr/bin/env bash
# One-step start for Mac/Linux: sets up a private Python environment, then opens the local page.
set -euo pipefail
cd "$(dirname "$0")"
command -v python3 >/dev/null || { echo "Please install Python 3.10 or newer first."; exit 1; }
[ -d .venv ] || python3 -m venv .venv
. .venv/bin/activate
pip install -q -r requirements.txt
exec python -m vsocial ui "$@"
