#!/usr/bin/env bash
# Pinned local Bun + immutable Git revision; no remote installer execution.
set -euo pipefail
umask 077
ROOT="${HERMESYF_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
export HERMESYF_REPO="$ROOT" HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"
export PATH="$HOME/.local/bin:$HOME/.bun/bin:$HOME/go/bin:$PATH"
INSTALL_DIR="${BLITZ_DIR:-$HERMES_HOME/blitzstrike}"
export BLITZ_DIR="$INSTALL_DIR"
# Defaults are shipped/reviewed with the installer, not typed by the operator.
if [ -z "${BLITZSTRIKE_REF:-}" ]; then
    BLITZSTRIKE_REF="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["blitzstrike"]["commit"])' "$ROOT/deploy/versions.json")"
fi
BUN="$(command -v bun)" || { printf 'Missing Bun; run deploy.sh to bootstrap tools\n' >&2; exit 1; }
BUN_SHA256="${BUN_SHA256:-$(sha256sum "$BUN" | cut -d' ' -f1)}"
BUN_VERSION="${BUN_VERSION:-$("$BUN" --version)}"
export BLITZSTRIKE_REF BUN_VERSION BUN_SHA256
[[ "$BUN_SHA256" =~ ^[0-9a-f]{64}$ ]] || { printf 'Invalid BUN_SHA256\n' >&2; exit 1; }
[[ "$BLITZSTRIKE_REF" =~ ^[0-9a-f]{40}$ ]] || { printf 'Invalid BLITZSTRIKE_REF\n' >&2; exit 1; }
export BUN
printf '%s  %s\n' "$BUN_SHA256" "$BUN" | sha256sum -c - >/dev/null
[ "$("$BUN" --version)" = "$BUN_VERSION" ] || { printf 'Bun version mismatch\n' >&2; exit 1; }
if [ -z "${YF_PYTHON:-}" ]; then
    . "$ROOT/scripts/_activation.sh"
    ENV_SCRIPT="$(hermes_compose_env "$ROOT" sh)"
    hermes_apply_env "$ENV_SCRIPT"
    export YF_PYTHON="${PYTHON:-$(command -v python3)}"
fi
# Validate profile policy before modifying an existing MCP runtime.
"$YF_PYTHON" - "$ROOT" "$HERMES_HOME" "$INSTALL_DIR" <<'PY'
import importlib.util,sys
from pathlib import Path
root,home,blitz=map(Path,sys.argv[1:])
spec=importlib.util.spec_from_file_location('yf_health',root/'scripts/yf_healthcheck.py')
health=importlib.util.module_from_spec(spec);spec.loader.exec_module(health)
for p in (home,home/'config.yaml',blitz):health.reject_symlinks(p)
try:import hermes_yaml as yaml
except ImportError:import yaml
p=home/'config.yaml'
doc=(yaml.safe_load(p.read_text()) or {}) if p.exists() else {}
e=doc.get('mcp_servers',{}).get('blitzstrike')
if e is not None and (not isinstance(e,dict) or e.get('enabled',True) is False):
    raise SystemExit('Existing blitzstrike configuration disabled/invalid; preserved without rebuild')
PY
if [ -e "$INSTALL_DIR" ]; then
    git -C "$INSTALL_DIR" rev-parse --is-inside-work-tree >/dev/null
    [ "$(git -C "$INSTALL_DIR" rev-parse --show-toplevel)" = "$(cd "$INSTALL_DIR" && pwd -P)" ] || {
        printf 'Destination is not a repository root\n' >&2; exit 1;
    }
    [ -z "$(git -C "$INSTALL_DIR" status --porcelain --untracked-files=no)" ] || {
        printf 'Dirty BlitzStrike checkout; preserving local changes\n' >&2; exit 1;
    }
else
    git clone --no-checkout https://github.com/shinthink/blitzstrike.git "$INSTALL_DIR"
fi
git -C "$INSTALL_DIR" fetch origin "$BLITZSTRIKE_REF"
git -C "$INSTALL_DIR" checkout --detach "$BLITZSTRIKE_REF"
[ "$(git -C "$INSTALL_DIR" rev-parse HEAD)" = "$BLITZSTRIKE_REF" ]
cd "$INSTALL_DIR"
LOCK='bun.lock'
# Upstream package.json and bun.lock disagree at this fixed commit. The
# corrected lock is shipped here, hash-bound, and installed only with frozen.
python3 - "$ROOT" "$INSTALL_DIR" <<'PY'
import hashlib,json,sys
from pathlib import Path
root,blitz=map(Path,sys.argv[1:])
pin=json.loads((root/'deploy/versions.json').read_text())['blitzstrike']
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
if sha(blitz/'package.json')!=pin['package_sha256']:raise SystemExit('MCP package digest mismatch')
lock=root/'deploy/blitzstrike.bun.lock'
if sha(lock)!=pin['lock_sha256']:raise SystemExit('MCP shipped lock digest mismatch')
# Never edit the external Git working tree; use a detached build workspace.
PY
BUILD_DIR="$(mktemp -d "$HERMES_HOME/.blitz-build.XXXXXXXX")"
trap 'rm -rf "$BUILD_DIR"' EXIT
git archive "$BLITZSTRIKE_REF" | tar -x -C "$BUILD_DIR"
cp "$ROOT/deploy/blitzstrike.bun.lock" "$BUILD_DIR/bun.lock"
cd "$BUILD_DIR"
"$BUN" install --frozen-lockfile
"$BUN" build src/index.ts --outdir dist --target node --format esm --external playwright-core
[ -s dist/index.js ]
# Runtime may lazily load playwright-core; retain the exact frozen node_modules.
mkdir -p "$INSTALL_DIR/dist"
cp dist/index.js "$INSTALL_DIR/dist/index.js"
if [ -d "$INSTALL_DIR/node_modules" ]; then
    mv "$INSTALL_DIR/node_modules" "$HERMES_HOME/node_modules.backup.$(date -u +%Y%m%dT%H%M%S)"
fi
mv node_modules "$INSTALL_DIR/node_modules"
# Manifest records the reviewed runtime lock separately from the pristine Git lock.
cp bun.lock "$INSTALL_DIR/runtime.bun.lock"
export BLITZ_LOCK="runtime.bun.lock"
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
try:
    import hermes_yaml as yaml
except ImportError:
    import yaml
current = home / 'config.yaml'
health.reject_symlinks(current)
old_document = yaml.safe_load(current.read_text()) if current.exists() else {}
from scripts.mcp_install_config import merged_config
config = merged_config((old_document or {}).get('mcp_servers', {}).get('blitzstrike'), config)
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
