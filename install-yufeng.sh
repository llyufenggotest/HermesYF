#!/usr/bin/env bash
# Install profile-local skills, launchers and the optional neutral research context.
set -euo pipefail
umask 077
ROOT="${HERMESYF_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
export HERMESYF_REPO="$ROOT" HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"
export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
if [ -z "${YF_PYTHON:-}" ]; then
    . "$ROOT/scripts/_activation.sh"
    ENV_SCRIPT="$(hermes_compose_env "$ROOT" sh)"
    hermes_apply_env "$ENV_SCRIPT"
    export YF_PYTHON="${PYTHON:-$(command -v python3)}"
fi
# Check original paths before --paths-shell canonicalizes them; never traverse a
# symlinked profile/tools directory, including an intermediate path component.
"$YF_PYTHON" - <<'PY'
import importlib.util
import os
from pathlib import Path
root = Path(os.environ['HERMESYF_REPO'])
spec = importlib.util.spec_from_file_location('yf_health', root / 'scripts/yf_healthcheck.py')
health = importlib.util.module_from_spec(spec)
spec.loader.exec_module(health)
home = Path(os.environ['HERMES_HOME']).expanduser().absolute()
health.reject_symlinks(home)
default = Path.home() / 'pentest' if home == Path.home() / '.hermes' else home / 'pentest'
health.reject_symlinks(Path(os.environ.get('PENTEST_DIR', str(default))).expanduser())
PY
PATHS="$("$YF_PYTHON" "$ROOT/scripts/yf_healthcheck.py" --paths-shell)"
eval "$PATHS"
"$YF_PYTHON" - <<'PY'
import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

root = Path(os.environ['HERMESYF_REPO'])
home = Path(os.environ['HERMES_HOME'])
tools = Path(os.environ['PENTEST_DIR'])
spec = importlib.util.spec_from_file_location('yf_health', root / 'scripts/yf_healthcheck.py')
health = importlib.util.module_from_spec(spec)
spec.loader.exec_module(health)
install_context = os.environ.get('YF_INSTALL_RESEARCH_CONTEXT', '1') != '0'

# Discover and validate the complete write set before the first copy. Symlink
# checks precede even backup reads; copying a symlink target can leak secrets.
skills = []
for source in (root / 'skills', root / 'skills-local'):
    health.reject_symlinks(source)
    if source.is_dir():
        for src in sorted(source.rglob('*')):
            health.reject_symlinks(src)
            if src.is_file():
                skills.append((src, home / 'skills' / src.relative_to(source)))
launchers = sorted((root / 'deploy-tools').glob('*.py'))
plugin = root / 'plugins/yufeng-armor'
plugin_files = [(plugin / name, home / 'plugins/yufeng-armor' / name)
                for name in ('__init__.py', 'plugin.yaml')] if install_context else []
for src, dst in skills + plugin_files:
    health.reject_symlinks(src)
    health.reject_symlinks(dst)
    if not src.is_file():
        raise SystemExit('Missing installation source: ' + str(src))
for src in launchers:
    health.reject_symlinks(src)
for dst in [home, tools, home / 'skills', home / 'memories', home / 'SOUL.md',
            home / 'AGENTS.md', home / 'memories/MEMORY.md', home / 'memories/USER.md',
            home / 'config.yaml', home / 'plugins',
            *(tools / src.name for src in launchers),
            *(tools / name for name in ('skill_index.md', 'skill_index.json', 'deploy_check.sh'))]:
    health.reject_symlinks(dst)

home.mkdir(parents=True, exist_ok=True, mode=0o700)
backup = Path(tempfile.mkdtemp(prefix='deployment-backup.', dir=home))
backup.chmod(0o700)
for src, dst in skills:
    health.copy_with_backup(src, dst, backup / 'skills' / dst.relative_to(home / 'skills'))
for src, dst in plugin_files:
    health.copy_with_backup(src, dst, backup / 'plugins/yufeng-armor' / src.name)

tools.mkdir(parents=True, exist_ok=True, mode=0o700)
# launchers bind the selected repository/profile rather than a fixed root path.
for src in launchers:
    dst = tools / src.name
    health.backup_existing(dst, backup / 'tools' / src.name)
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
    health.private_write(dst, launcher.encode())
    dst.chmod(0o700)
# Generate in a private staging directory, then publish only known index files.
spec = importlib.util.spec_from_file_location('yf_skill_index', root / 'deploy-tools/build_skill_index.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
with tempfile.TemporaryDirectory(prefix='skill-index.', dir=backup) as staging:
    module.OUT_DIR = Path(staging)
    sys.argv = ['build_skill_index.py']
    if module.main() != 0:
        raise SystemExit('Skill index generation failed')
    for name in ('skill_index.md', 'skill_index.json'):
        health.copy_with_backup(Path(staging) / name, tools / name, backup / 'tools' / name)
check = tools / 'deploy_check.sh'
health.backup_existing(check, backup / 'tools/deploy_check.sh')
health.private_write(check, ('#!/usr/bin/env bash\nexport HERMESYF_REPO=' + shlex.quote(str(root)) +
                     '\nexport HERMES_HOME=' + shlex.quote(str(home)) +
                     '\nexport PENTEST_DIR=' + shlex.quote(str(tools)) +
                     '\nexport YF_PYTHON=' + shlex.quote(sys.executable) +
                     '\nexec bash ' + shlex.quote(str(root / 'scripts/deploy_check.sh')) + ' "$@"\n').encode())
check.chmod(0o700)
# 2026-12-07 修：原来这里只写通用模板，**从来不装御风人格** —— 一键部署完 SOUL.md
# 是 "You are Hermes, an assistant for research and engineering"，人格全靠插件锚，
# 用户反馈"装了不听话"根因就在这。现在：默认模板/不存在 → 装 SOUL-yufeng.md / AGENTS-yufeng.md；
# 已有自定义内容 → 保留不动（不覆盖用户自己的东西）。
_persona = [('SOUL-yufeng.md', 'SOUL.md'), ('AGENTS-yufeng.md', 'AGENTS.md')]
for _src_name, _dst_name in _persona:
    _src = root / _src_name
    if not _src.is_file():
        continue
    _dst = home / _dst_name
    _cur = b''
    try:
        _cur = _dst.read_bytes() if _dst.exists() else b''
    except Exception:
        _cur = b''
    _is_stock = (not _cur) or (b'You are Hermes, an assistant for research' in _cur) \
        or (b'# Local installation' in _cur) or (b'# Identity\nYou are Hermes' in _cur)
    if _is_stock:
        health.copy_with_backup(_src, _dst, backup / _dst_name)
        print('persona installed: ' + _dst_name + ' <- ' + _src_name)
    else:
        print('custom ' + _dst_name + ' preserved (not overwritten)')

# First-install identity contains no imported operator preferences or invented
# infrastructure. Every existing identity, memory and business setting survives.
for rel, content in {
    'SOUL.md': '# Identity\nYou are Hermes, an assistant for research and engineering. Report verified results and uncertainties plainly.\n',
    'AGENTS.md': '# Local installation\nRepository: ' + str(root) + '\nTools: ' + str(tools) + '\nProfile: ' + str(home) + '\n',
    'memories/MEMORY.md': '# Installation facts\nRepository: ' + str(root) + '\nTools: ' + str(tools) + '\nModel, network and proxy runtime readiness have not been verified.\n',
    'memories/USER.md': '# User\nNo user preferences have been configured by this installer.\n',
}.items():
    dst = home / rel
    if not dst.exists():
        health.private_write(dst, content.encode())

if install_context:
    # Mutate only the allow-list through Hermes' supported CLI. Preserve a
    # private original config first and verify the exact name/status afterward.
    health.backup_existing(home / 'config.yaml', backup / 'config.yaml')
    subprocess.run([sys.executable, str(root / 'hermes'), 'plugins', 'enable', 'yufeng-armor'],
                   cwd=root, check=True, stdin=subprocess.DEVNULL, timeout=60)
    result = subprocess.run([sys.executable, str(root / 'hermes'), 'plugins', 'list', '--json'],
                            cwd=root, check=True, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=60)
    rows = json.loads(result.stdout)
    if not health.plugin_enabled(rows, 'yufeng-armor'):
        raise SystemExit('Research-context plugin is not exactly enabled')
    matching = [row for row in rows if row.get('name') == 'yufeng-armor']
    if matching[0].get('version') != '5.0.0':
        raise SystemExit('yufeng-armor plugin version is not v5.0.0')
    print('yufeng-armor v5 installed and enabled for this profile; hook execution not verified.')
else:
    print('Research-context installation explicitly disabled; existing plugins unchanged.')
print('Skills/scripts installed. Private backups: ' + str(backup))
print('Existing SOUL/AGENTS/memories/business settings preserved; no gateway restart performed.')
PY
