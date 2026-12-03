#!/usr/bin/env bash
# Read-only, local deployment readiness; no SSH, installation or restart.
set -euo pipefail
ROOT="${HERMESYF_REPO:-${INSTALL_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}}"
export HERMESYF_REPO="$ROOT" INSTALL_DIR="$ROOT"
export PATH="$HOME/.local/bin:$HOME/.bun/bin:$HOME/go/bin:$PATH"
# Compose the already installed PM environment. Unlike run-in-hermes-env, this
# path never syncs or installs dependencies during a health check.
if [ -z "${YF_PYTHON:-}" ]; then
    . "$ROOT/scripts/_activation.sh"
    ENV_SCRIPT="$(hermes_compose_env "$ROOT" sh)" || exit 1
    hermes_apply_env "$ENV_SCRIPT"
    YF_PYTHON="${PYTHON:-$(command -v python3)}"
fi
exec "$YF_PYTHON" "$ROOT/scripts/yf_healthcheck.py" "$@"
