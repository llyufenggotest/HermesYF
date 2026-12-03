#!/usr/bin/env bash
# Deploy only reviewed immutable revisions. Scanners/proxy are prerequisites.
set -euo pipefail
umask 077
export PATH="$HOME/.local/bin:$HOME/.bun/bin:$HOME/go/bin:$PATH"
INSTALL_DIR="${INSTALL_DIR:-$HOME/HermesYF}"
export HERMESYF_REPO="$INSTALL_DIR"
export HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"
REPO_URL="https://github.com/llyufenggotest/HermesYF.git"
: "${HERMESYF_REF:?Set HERMESYF_REF to a reviewed full commit SHA}"
: "${BLITZSTRIKE_REF:?Set BLITZSTRIKE_REF to a reviewed full commit SHA}"
: "${BUN_VERSION:?Set BUN_VERSION to the exact preinstalled Bun version}"
: "${BUN_SHA256:?Set reviewed SHA256 of the preinstalled Bun executable}"
[[ "$BUN_SHA256" =~ ^[0-9a-f]{64}$ ]] || { printf 'Invalid BUN_SHA256\n' >&2; exit 1; }
[[ "$HERMESYF_REF" =~ ^[0-9a-f]{40}$ ]] || { printf 'Invalid HERMESYF_REF\n' >&2; exit 1; }
[[ "$BLITZSTRIKE_REF" =~ ^[0-9a-f]{40}$ ]] || { printf 'Invalid BLITZSTRIKE_REF\n' >&2; exit 1; }
for tool in git python3 bun; do
    command -v "$tool" >/dev/null || { printf 'Missing prerequisite: %s\n' "$tool" >&2; exit 1; }
done
printf '%s  %s\n' "$BUN_SHA256" "$(command -v bun)" | sha256sum -c - >/dev/null
[ "$(bun --version)" = "$BUN_VERSION" ] || { printf 'Bun version mismatch\n' >&2; exit 1; }
if [ -e "$INSTALL_DIR" ]; then
    git -C "$INSTALL_DIR" rev-parse --is-inside-work-tree >/dev/null
    [ "$(git -C "$INSTALL_DIR" rev-parse --show-toplevel)" = "$(cd "$INSTALL_DIR" && pwd -P)" ] || {
        printf 'Destination is not a repository root\n' >&2; exit 1;
    }
    [ -z "$(git -C "$INSTALL_DIR" status --porcelain --untracked-files=all)" ] || {
        printf 'Refusing to update a dirty checkout; local changes preserved\n' >&2; exit 1;
    }
    git -C "$INSTALL_DIR" fetch origin "$HERMESYF_REF"
    git -C "$INSTALL_DIR" merge-base --is-ancestor HEAD "$HERMESYF_REF" || {
        printf 'Pinned revision is not a fast-forward; checkout left unchanged\n' >&2; exit 1;
    }
else
    git clone --no-checkout "$REPO_URL" "$INSTALL_DIR"
    git -C "$INSTALL_DIR" fetch origin "$HERMESYF_REF"
fi
git -C "$INSTALL_DIR" checkout --detach "$HERMESYF_REF"
[ "$(git -C "$INSTALL_DIR" rev-parse HEAD)" = "$HERMESYF_REF" ]
cd "$INSTALL_DIR"
python3 scripts/yf_healthcheck.py --json --sections dependencies
bash setup-hermes.sh
. "$INSTALL_DIR/scripts/_activation.sh"
ENV_SCRIPT="$(hermes_compose_env "$INSTALL_DIR" sh)"
hermes_apply_env "$ENV_SCRIPT"
export YF_PYTHON="${PYTHON:-$(command -v python3)}"
PATHS="$("$YF_PYTHON" scripts/yf_healthcheck.py --paths-shell)"
eval "$PATHS"
# Pin variables are local shell assignments as well as environment inputs;
# pass them explicitly to the child installer.
export HERMESYF_REF BLITZSTRIKE_REF BUN_VERSION BUN_SHA256
for script in install-yufeng.sh install-blitzstrike.sh; do
    [ -f "$INSTALL_DIR/$script" ] || { printf 'Required installer missing: %s\n' "$script" >&2; exit 1; }
    bash "$INSTALL_DIR/$script"
done
# Acceptance failure reaches the caller before any success text.
bash "$INSTALL_DIR/scripts/deploy_check.sh" --json
printf 'Deployment readiness passed for %s at %s\n' "$HERMES_HOME" "$HERMESYF_REF"
printf 'No gateway restart performed. Configure model credentials separately.\n'
