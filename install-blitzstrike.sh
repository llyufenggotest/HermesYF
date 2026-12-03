#!/usr/bin/env bash
# Pinned local Bun + immutable Git revision; no remote installer execution.
set -euo pipefail
umask 077
ROOT="${HERMESYF_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
export HERMESYF_REPO="$ROOT" HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"
export PATH="$HOME/.local/bin:$HOME/.bun/bin:$HOME/go/bin:$PATH"
INSTALL_DIR="${BLITZ_DIR:-$HERMES_HOME/blitzstrike}"
export BLITZ_DIR="$INSTALL_DIR"
: "${BLITZSTRIKE_REF:?Set a reviewed full commit SHA}"
: "${BUN_VERSION:?Set exact preinstalled Bun version; automatic installation is not supported}"
: "${BUN_SHA256:?Set reviewed SHA256 of the preinstalled Bun executable}"
[[ "$BUN_SHA256" =~ ^[0-9a-f]{64}$ ]] || { printf 'Invalid BUN_SHA256\n' >&2; exit 1; }
[[ "$BLITZSTRIKE_REF" =~ ^[0-9a-f]{40}$ ]] || { printf 'Invalid BLITZSTRIKE_REF\n' >&2; exit 1; }
BUN="$(command -v bun)" || { printf 'Missing Bun; no runtime was installed\n' >&2; exit 1; }
export BUN
printf '%s  %s\n' "$BUN_SHA256" "$BUN" | sha256sum -c - >/dev/null
[ "$("$BUN" --version)" = "$BUN_VERSION" ] || { printf 'Bun version mismatch\n' >&2; exit 1; }
if [ -z "${YF_PYTHON:-}" ]; then
    . "$ROOT/scripts/_activation.sh"
    ENV_SCRIPT="$(hermes_compose_env "$ROOT" sh)"
    hermes_apply_env "$ENV_SCRIPT"
    export YF_PYTHON="${PYTHON:-$(command -v python3)}"
fi
if [ -e "$INSTALL_DIR" ]; then
    git -C "$INSTALL_DIR" rev-parse --is-inside-work-tree >/dev/null
    [ "$(git -C "$INSTALL_DIR" rev-parse --show-toplevel)" = "$(cd "$INSTALL_DIR" && pwd -P)" ] || {
        printf 'Destination is not a repository root\n' >&2; exit 1;
    }
    [ -z "$(git -C "$INSTALL_DIR" status --porcelain --untracked-files=all)" ] || {
        printf 'Dirty BlitzStrike checkout; preserving local changes\n' >&2; exit 1;
    }
else
    git clone --no-checkout https://github.com/shinthink/blitzstrike.git "$INSTALL_DIR"
fi
git -C "$INSTALL_DIR" fetch origin "$BLITZSTRIKE_REF"
git -C "$INSTALL_DIR" checkout --detach "$BLITZSTRIKE_REF"
[ "$(git -C "$INSTALL_DIR" rev-parse HEAD)" = "$BLITZSTRIKE_REF" ]
cd "$INSTALL_DIR"
LOCK=''
for candidate in bun.lock bun.lockb; do
    if git ls-files --error-unmatch "$candidate" >/dev/null 2>&1; then LOCK="$candidate"; break; fi
done
[ -n "$LOCK" ] || { printf 'Pinned source has no tracked Bun lockfile\n' >&2; exit 1; }
export BLITZ_LOCK="$LOCK"
"$BUN" install --frozen-lockfile
"$BUN" build src/index.ts --outdir dist --target node --format esm --external playwright-core
[ -s dist/index.js ]
cd "$ROOT"
"$YF_PYTHON" - <<'PY'
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
root = Path(os.environ['HERMESYF_REPO'])
sys.path.insert(0, str(root))
home = Path(os.environ['HERMES_HOME'])
blitz = Path(os.environ['BLITZ_DIR']).resolve()
home.mkdir(parents=True, exist_ok=True)
spec = importlib.util.spec_from_file_location('yf_health', root / 'scripts/yf_healthcheck.py')
health = importlib.util.module_from_spec(spec)
spec.loader.exec_module(health)
config = {'command': os.environ['BUN'], 'args': [str(blitz / 'dist/index.js'), 'serve', '--mcp'],
          'enabled': True, 'sampling': {'enabled': False}, 'connect_timeout': 30}
# Probe before persisting. No interactive 'save anyway' branch exists here.
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    checked = health.check_mcp(config, health.probe_mcp)
if not checked['ok']:
    raise SystemExit('MCP handshake/tools/read-only status call failed; not registered')
from hermes_cli.mcp_config import _save_mcp_server
backup = Path(tempfile.mkdtemp(prefix='mcp-backup.', dir=home))
current = home / 'config.yaml'
if current.exists():
    shutil.copy2(current, backup / 'config.yaml')
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    saved = _save_mcp_server('blitzstrike', config)
if not saved:
    raise SystemExit('MCP config save failed')
# Read the exact persisted record, then re-probe it; a successful save is not
# acceptance. Values and MCP response bodies are not printed.
try:
    import hermes_yaml as yaml
except ImportError:
    import yaml
entry = yaml.safe_load(current.read_text()).get('mcp_servers', {}).get('blitzstrike')
if entry != config:
    raise SystemExit('MCP config readback mismatch')
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    checked = health.check_mcp(entry, health.probe_mcp)
if not checked['ok']:
    raise SystemExit('Persisted MCP configuration failed verification')
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
manifest = {'schema': 1, 'blitzstrike_commit': subprocess.check_output(['git', '-C', str(blitz), 'rev-parse', 'HEAD'], text=True).strip(),
            'blitzstrike_dir': str(blitz), 'bun_path': os.environ['BUN'],
            'bun_version': os.environ['BUN_VERSION'], 'bun_sha256': sha(Path(os.environ['BUN'])),
            'lockfile': os.environ['BLITZ_LOCK'], 'lock_sha256': sha(blitz / os.environ['BLITZ_LOCK']),
            'bundle_sha256': sha(blitz / 'dist/index.js'), 'mcp': checked,
            'hermes_commit': subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip(),
            'dependencies': health.check_dependencies(), 'home': str(home), 'repo': str(root)}
fd, temp = tempfile.mkstemp(prefix='mcp-manifest.', dir=home)
previous_manifest = home / 'mcp-install-manifest.json'
if previous_manifest.exists():
    shutil.copy2(previous_manifest, backup / 'mcp-install-manifest.json')
with os.fdopen(fd, 'w') as stream:
    json.dump(manifest, stream, indent=2, sort_keys=True)
os.replace(temp, home / 'mcp-install-manifest.json')
if not health.check_manifest(home)['ok']:
    raise SystemExit('Manifest readback failed')
print('MCP enabled, initialize/tools/status verified; manifest recorded')
PY
printf 'No gateway restart performed.\n'
