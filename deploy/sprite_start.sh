#!/usr/bin/env bash
set -euo pipefail

# Bootstrap and run PR Chaos & Security Guardian inside a Fly.io Sprite.
if ! command -v uv >/dev/null 2>&1; then
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$PATH"
fi

uv sync --no-dev
exec uv run uvicorn pr_guardian.app:app --host 0.0.0.0 --port "${PORT:-8080}"
