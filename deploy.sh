#!/usr/bin/env bash
# One command: system prerequisites -> pinned tools -> Hermes -> MCP -> acceptance.
set -euo pipefail
umask 077
export SHELL="${SHELL:-/bin/bash}"
export PATH="$HOME/.local/bin:$HOME/.bun/bin:$HOME/go/bin:$PATH"
INSTALL_DIR="${INSTALL_DIR:-$HOME/HermesYF}"
export HERMESYF_REPO="$INSTALL_DIR" HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"
REPO_URL="${HERMESYF_REPO_URL:-https://github.com/llyufenggotest/HermesYF.git}"
case "$(uname -s)" in Linux) ;; *) printf 'This one-command installer supports Linux Debian/Ubuntu.\n' >&2; exit 1 ;; esac
if [ "$(id -u)" -eq 0 ]; then SUDO=(); else command -v sudo >/dev/null || { printf 'sudo is required for system packages\n' >&2; exit 1; }; SUDO=(sudo); fi
command -v apt-get >/dev/null || { printf 'apt-get is required (Debian/Ubuntu).\n' >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
"${SUDO[@]}" apt-get update -qq
"${SUDO[@]}" apt-get install -y -qq git curl ca-certificates unzip tar gzip xz-utils python3 nmap libpcap0.8 iproute2 util-linux build-essential libffi-dev libssl-dev
if [ -e "$INSTALL_DIR" ]; then
    EXISTING_CHECKOUT=1
    [ ! -L "$INSTALL_DIR" ] || { printf 'Symlink checkout refused\n' >&2; exit 1; }
    [ "$(git -C "$INSTALL_DIR" rev-parse --show-toplevel)" = "$(cd "$INSTALL_DIR" && pwd -P)" ] || { printf 'Destination is not a repository root\n' >&2; exit 1; }
    [ -z "$(git -C "$INSTALL_DIR" status --porcelain --untracked-files=all)" ] || { printf 'Dirty checkout; local changes preserved\n' >&2; exit 1; }
else
    EXISTING_CHECKOUT=0
    git clone --no-checkout "$REPO_URL" "$INSTALL_DIR"
fi
# Resolve once, then use the immutable object for the rest of this invocation.
if [ -z "${HERMESYF_REF:-}" ]; then
    git -C "$INSTALL_DIR" fetch --no-tags origin main
    HERMESYF_REF="$(git -C "$INSTALL_DIR" rev-parse FETCH_HEAD)"
else
    [[ "$HERMESYF_REF" =~ ^[0-9a-f]{40}$ ]] || { printf 'Invalid HERMESYF_REF\n' >&2; exit 1; }
    git -C "$INSTALL_DIR" fetch --no-tags origin "$HERMESYF_REF"
fi
if [ "$EXISTING_CHECKOUT" -eq 1 ] && git -C "$INSTALL_DIR" rev-parse --verify HEAD >/dev/null 2>&1; then
    git -C "$INSTALL_DIR" merge-base --is-ancestor HEAD "$HERMESYF_REF" || { printf 'Non fast-forward update refused\n' >&2; exit 1; }
fi
git -C "$INSTALL_DIR" checkout --detach "$HERMESYF_REF"
cd "$INSTALL_DIR"
export HERMESYF_REF
python3 scripts/bootstrap_dependencies.py --install --templates --manifest deploy/versions.json
python3 scripts/yf_healthcheck.py --json --sections dependencies
# No model/API key is required to install and exercise local software.
bash setup-hermes.sh
. "$INSTALL_DIR/scripts/_activation.sh"
ENV_SCRIPT="$(hermes_compose_env "$INSTALL_DIR" sh)"
hermes_apply_env "$ENV_SCRIPT"
export YF_PYTHON="${PYTHON:-$(command -v python3)}"
export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"
PATHS="$("$YF_PYTHON" scripts/yf_healthcheck.py --paths-shell)"
eval "$PATHS"
export INSTALL_DIR="$INSTALL_DIR"
bash "$INSTALL_DIR/install-yufeng.sh"
bash "$INSTALL_DIR/install-blitzstrike.sh"
bash "$INSTALL_DIR/scripts/deploy_check.sh" --json --installation
printf '\nSoftware installation verified at %s\n' "$HERMESYF_REF"
printf 'Next (works in your current shell): %q setup\n' "$HOME/.local/bin/hermes"
printf 'New shells load the persisted PATH. Configure your own proxy for external assessments.\n'
printf 'No business service or gateway was restarted.\n'
