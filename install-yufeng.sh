#!/usr/bin/env bash
# Install skills and operational scripts. Existing role prompts/plugins are untouched.
set -euo pipefail
umask 077
ROOT="${HERMESYF_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
export HERMESYF_REPO="$ROOT" HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"
export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"
if [ -z "${YF_PYTHON:-}" ]; then
    . "$ROOT/scripts/_activation.sh"
    ENV_SCRIPT="$(hermes_compose_env "$ROOT" sh)"
    hermes_apply_env "$ENV_SCRIPT"
    export YF_PYTHON="${PYTHON:-$(command -v python3)}"
fi
PATHS="$("$YF_PYTHON" "$ROOT/scripts/yf_healthcheck.py" --paths-shell)"
eval "$PATHS"
# This installer does not enable or repair legacy role anchors. Status is exact
# JSON, and is informational rather than proof of hook injection.
if "$YF_PYTHON" "$ROOT/hermes" plugins list --json 2>/dev/null |
   "$YF_PYTHON" "$ROOT/scripts/yf_healthcheck.py" --plugin-status yufeng-armor; then
    printf 'Existing plugin status: enabled; role content not modified or verified\n'
else
    printf 'Existing plugin status: not enabled or unavailable; left unchanged\n'
fi
mkdir -p "$HERMES_HOME"
BACKUP_DIR="$(mktemp -d "$HERMES_HOME/deployment-backup.XXXXXXXX")"
export BACKUP_DIR
# Copy with backups, preserving user-created skills and the old prompt files.
"$YF_PYTHON" - <<'PY'
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
root = Path(os.environ['HERMESYF_REPO'])
home = Path(os.environ['HERMES_HOME'])
tools = Path(os.environ['PENTEST_DIR'])
backup = Path(os.environ['BACKUP_DIR'])
spec = importlib.util.spec_from_file_location('yf_health', root / 'scripts/yf_healthcheck.py')
health = importlib.util.module_from_spec(spec)
spec.loader.exec_module(health)

def copy_file(src, dst, group):
    old = backup / group / dst.relative_to(home if group == 'skills' else tools)
    health.copy_with_backup(src, dst, old)

for source in (root / 'skills', root / 'skills-local'):
    if source.is_dir():
        for src in sorted(source.rglob('*')):
            if src.is_symlink():
                raise SystemExit('Symlink in skill source')
            if src.is_file():
                copy_file(src, home / 'skills' / src.relative_to(source), 'skills')
tools.mkdir(parents=True, exist_ok=True)
# launchers bind the selected repository/profile rather than a fixed root path.
import shlex
for src in sorted((root / 'deploy-tools').glob('*.py')):
    dst = tools / src.name
    if dst.exists():
        old = backup / 'tools' / src.name
        old.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(dst, old)
    if dst.is_symlink():
        raise SystemExit('Symlink in tools destination')
    launcher = ('#!' + sys.executable + '\nimport os, runpy, sys\n'
                + 'os.environ["HERMES_HOME"] = ' + repr(str(home)) + '\n'
                + 'os.environ["HERMESYF_REPO"] = ' + repr(str(root)) + '\n'
                + 'os.environ["PENTEST_DIR"] = ' + repr(str(tools)) + '\n'
                + 'sys.path.insert(0, ' + repr(str(root)) + ')\n'
                + ('import importlib.util\nspec = importlib.util.spec_from_file_location("yf_index", '
                   + repr(str(src)) + ')\nmodule = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(module)\n'
                   + 'from pathlib import Path\nmodule.OUT_DIR = Path(' + repr(str(tools)) + ')\nraise SystemExit(module.main())\n'
                   if src.name == 'build_skill_index.py' else
                   'runpy.run_path(' + repr(str(src)) + ', run_name="__main__")\n'))
    dst.write_text(launcher)
    dst.chmod(0o700)
# build_skill_index currently has a legacy output constant; bind it here without
# modifying another worker's source file.
spec = importlib.util.spec_from_file_location('yf_skill_index', root / 'deploy-tools/build_skill_index.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
for name in ('skill_index.md', 'skill_index.json'):
    current = tools / name
    if current.is_symlink():
        raise SystemExit('Symlink in index destination')
    if current.exists():
        shutil.copy2(current, backup / name)
module.OUT_DIR = tools
sys.argv = ['build_skill_index.py']
if module.main() != 0:
    raise SystemExit('Skill index generation failed')
for name in ('skill_index.md', 'skill_index.json'):
    (tools / name).chmod(0o600)
check = tools / 'deploy_check.sh'
if check.exists():
    shutil.copy2(check, backup / 'deploy_check.sh')
if check.is_symlink():
    raise SystemExit('Symlink in healthcheck destination')
check.write_text('#!/usr/bin/env bash\nexport HERMESYF_REPO=' + shlex.quote(str(root)) +
                 '\nexport HERMES_HOME=' + shlex.quote(str(home)) +
                 '\nexport PENTEST_DIR=' + shlex.quote(str(tools)) +
                 '\nexec bash ' + shlex.quote(str(root / 'scripts/deploy_check.sh')) + ' "$@"\n')
check.chmod(0o700)
mem = home / 'memories'
mem.mkdir(exist_ok=True)
for name, content in {
    'MEMORY.md': '# Deployment\nRepository: ' + str(root) + '\nTools: ' + str(tools) + '\nExternal scanner/proxy readiness must be checked; no fleet or proxy is assumed.\n',
    'USER.md': '# Preferences\nReport actual tool evidence and explicitly list blocked checks.\n',
}.items():
    dst = mem / name
    if not dst.exists():
        dst.write_text(content)
        dst.chmod(0o600)
PY
printf 'Skills/scripts installed. Backups: %s\n' "$BACKUP_DIR"
printf 'SOUL/AGENTS/plugins left unchanged; no gateway restart performed.\n'
