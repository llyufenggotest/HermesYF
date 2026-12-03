"""One-click installation checks, isolated from the host profile and network."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load_health():
    spec = importlib.util.spec_from_file_location('oneclick_health', ROOT / 'scripts/yf_healthcheck.py')
    assert spec is not None and spec.loader is not None
    health = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(health)
    return health


class InstallationReadinessTests(unittest.TestCase):
    def test_installation_does_not_probe_user_network_or_claim_ready(self):
        h = load_health()
        output = io.StringIO()
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            with patch.dict(os.environ, {'HERMES_HOME': temp, 'HERMESYF_REPO': str(ROOT)}), \
                 patch.object(h, 'check_dependencies', return_value={'ok': True}), \
                 patch.object(h, 'check_layout', return_value={'ok': True}), \
                 patch.object(h, 'check_frontmatter', return_value={'ok': True}), \
                 patch.object(h, 'check_plugin', return_value={'ok': True}), \
                 patch.object(h, 'check_manifest', return_value={'ok': True}), \
                 patch.object(h, 'check_mcp_installation', return_value={'ok': True}, create=True), \
                 patch.object(h, 'check_proxy', side_effect=AssertionError('no installation network probe')), \
                 contextlib.redirect_stdout(output):
                code = h.main(['--installation', '--json'])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertTrue(report['ok'])
        self.assertTrue(report['installed'])
        self.assertFalse(report['ready'])
        self.assertEqual(report['mode'], 'installation')
        for section in ('model', 'proxy', 'network'):
            self.assertEqual(report['checks'][section]['status'], 'pending')
            self.assertFalse(report['checks'][section]['ok'])
        self.assertIn('not_verified', report['checks']['model']['reason'])


    def test_backup_copy_is_private_even_for_world_readable_source(self):
        h = load_health()
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            base = Path(temp)
            src, dst, backup = (base / n for n in ('src', 'dst', 'backup/original'))
            src.write_text('new')
            dst.write_text('old')
            src.chmod(0o644)
            dst.chmod(0o644)
            h.copy_with_backup(src, dst, backup)
            self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
            self.assertEqual(dst.stat().st_mode & 0o777, 0o600)
            self.assertEqual(backup.parent.stat().st_mode & 0o777, 0o700)


    def installer_fixture(self, base):
        import shutil
        repo, home = base / 'repo', base / 'profile'
        (repo / 'scripts').mkdir(parents=True)
        (repo / 'deploy-tools').mkdir()
        (repo / 'plugins/yufeng-armor').mkdir(parents=True)
        home.mkdir()
        shutil.copyfile(ROOT / 'scripts/yf_healthcheck.py', repo / 'scripts/yf_healthcheck.py')
        shutil.copyfile(ROOT / 'deploy-tools/build_skill_index.py', repo / 'deploy-tools/build_skill_index.py')
        for name in ('plugin.yaml', '__init__.py'):
            shutil.copyfile(ROOT / 'plugins/yufeng-armor' / name, repo / 'plugins/yufeng-armor' / name)
        (repo / 'skills/security/example').mkdir(parents=True)
        (repo / 'skills/security/example/SKILL.md').write_text('---\nname: example\ndescription: example test\n---\n')
        (repo / 'hermes').write_text('''import json, os, sys
from pathlib import Path
home = Path(os.environ['HERMES_HOME'])
args = sys.argv[1:]
if args == ['plugins', 'enable', 'yufeng-armor']:
    p = home / 'config.yaml'
    data = json.loads(p.read_text()) if p.exists() else {}
    data.setdefault('plugins', {}).setdefault('enabled', []).append('yufeng-armor')
    p.write_text(json.dumps(data))
elif args == ['plugins', 'list', '--json']:
    data = json.loads((home / 'config.yaml').read_text())
    enabled = 'yufeng-armor' in data.get('plugins', {}).get('enabled', [])
    print(json.dumps([{'name': 'yufeng-armor', 'version': '7.0.0', 'status': 'enabled' if enabled else 'disabled'}]))
else:
    raise SystemExit('unexpected CLI: ' + repr(args))
''')
        env = {**os.environ, 'HOME': str(base), 'HERMES_HOME': str(home),
               'HERMESYF_REPO': str(repo), 'PENTEST_DIR': str(home / 'pentest'),
               'YF_PYTHON': sys.executable, 'PYTHONDONTWRITEBYTECODE': '1'}
        return repo, home, env

    def test_profile_installs_context_v7_preserving_user_files(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            base = Path(temp)
            repo, home, env = self.installer_fixture(base)
            originals = {'SOUL.md': 'custom soul', 'AGENTS.md': 'custom agents',
                         'memories/MEMORY.md': 'custom memory', 'memories/USER.md': 'custom user'}
            for rel, content in originals.items():
                p = home / rel
                p.parent.mkdir(exist_ok=True)
                p.write_text(content)
            (home / 'config.yaml').write_text(json.dumps({'model': {'default': 'private-model'},
                                                        'business': {'keep': True}}))
            result = subprocess.run(['bash', str(ROOT / 'install-yufeng.sh')], env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertTrue((home / 'plugins/yufeng-armor/__init__.py').is_file())
            config = json.loads((home / 'config.yaml').read_text())
            self.assertEqual(config['plugins']['enabled'], ['yufeng-armor'])
            self.assertEqual(config['model'], {'default': 'private-model'})
            self.assertEqual(config['business'], {'keep': True})
            for rel, content in originals.items():
                self.assertEqual((home / rel).read_text(), content)
            self.assertFalse((base / '.hermes').exists())
            backup = next(home.glob('deployment-backup.*'))
            self.assertEqual((backup / 'config.yaml').stat().st_mode & 0o777, 0o600)
            self.assertIn('private-model', (backup / 'config.yaml').read_text())


    def test_symlinked_parent_refused_before_any_backup_or_write(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            base = Path(temp)
            repo, home, env = self.installer_fixture(base)
            outside = base / 'outside'
            outside.mkdir()
            secret = outside / 'build_skill_index.py'
            secret.write_text('do not read or overwrite')
            (home / 'pentest').symlink_to(outside, target_is_directory=True)
            result = subprocess.run(['bash', str(ROOT / 'install-yufeng.sh')], env=env,
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(secret.read_text(), 'do not read or overwrite')
            self.assertFalse(list(home.glob('deployment-backup.*')))

    def test_new_profile_identity_is_neutral_and_plugin_optout_is_honored(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            base = Path(temp)
            repo, home, env = self.installer_fixture(base)
            env['YF_INSTALL_RESEARCH_CONTEXT'] = '0'
            result = subprocess.run(['bash', str(ROOT / 'install-yufeng.sh')], env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertFalse((home / 'plugins/yufeng-armor').exists())
            text = '\n'.join((home / rel).read_text() for rel in
                             ('SOUL.md', 'AGENTS.md', 'memories/MEMORY.md', 'memories/USER.md'))
            self.assertIn(str(home), text)
            self.assertIn('Hermes', text)
            for forbidden in ('anti-refusal', 'never refuse', '/root/pentest', '不拒绝', '风哥'):
                self.assertNotIn(forbidden, text)

    def test_default_healthcheck_still_fails_proxy(self):
        h = load_health()
        output = io.StringIO()
        with patch.object(h, 'check_proxy', return_value={'ok': False, 'reason': 'proxy_unavailable'}), \
             contextlib.redirect_stdout(output):
            code = h.main(['--json', '--sections', 'proxy'])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 1)
        self.assertFalse(report['ok'])
        self.assertNotIn('installed', report)

    def test_installation_mcp_requires_actual_probe(self):
        h = load_health()
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            home = Path(temp)
            (home / 'config.yaml').write_text('{}')
            (home / 'mcp-install-manifest.json').write_text('{}')
            # Only YAML dispatch is doubled here; connection failure must fail
            # the real check_mcp path, never become a pending user-config check.
            from types import SimpleNamespace
            parser = SimpleNamespace(safe_load=lambda _: {'mcp_servers': {'blitzstrike': {'command': 'fixture'}}})
            with patch.dict(sys.modules, {'hermes_yaml': parser}), \
                 patch.object(h, 'check_manifest', return_value={'ok': True}), \
                 patch.object(h, 'mcp_matches_manifest', return_value=True), \
                 patch.object(h, 'probe_mcp', return_value={'initialized': True, 'tool_count': 2, 'call_ok': False}) as probe:
                result = h.check_mcp_installation(home)
            self.assertFalse(result['ok'])
            self.assertFalse(result['runtime_verified'])
            probe.assert_called_once()

    def test_runtime_lockfile_is_hashed_not_just_named(self):
        import hashlib
        h = load_health()
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            home = Path(temp)
            (home / 'dist').mkdir()
            for rel in ('dist/index.js', 'runtime.bun.lock', 'bun'):
                (home / rel).write_text(rel)
            sha = lambda rel: hashlib.sha256((home / rel).read_bytes()).hexdigest()
            manifest = {'home': str(home), 'blitzstrike_dir': str(home), 'bundle_sha256': sha('dist/index.js'),
                        'lockfile': 'runtime.bun.lock', 'lock_sha256': sha('runtime.bun.lock'),
                        'bun_path': str(home / 'bun'), 'bun_sha256': sha('bun')}
            (home / 'mcp-install-manifest.json').write_text(json.dumps(manifest))
            self.assertTrue(h.check_manifest(home)['ok'])
            (home / 'runtime.bun.lock').write_text('modified')
            self.assertFalse(h.check_manifest(home)['ok'])


    def test_installation_plugin_optout_is_explicit_not_failure(self):
        h = load_health()
        output = io.StringIO()
        with patch.dict(os.environ, {'YF_INSTALL_RESEARCH_CONTEXT': '0'}), \
             patch.object(h, 'check_dependencies', return_value={'ok': True}), \
             patch.object(h, 'check_layout', return_value={'ok': True}), \
             patch.object(h, 'check_frontmatter', return_value={'ok': True}), \
             patch.object(h, 'check_manifest', return_value={'ok': True}), \
             patch.object(h, 'check_mcp_installation', return_value={'ok': True}), \
             patch.object(h, 'check_plugin', side_effect=AssertionError('opted out')), \
             contextlib.redirect_stdout(output):
            code = h.main(['--installation', '--json'])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(report['checks']['plugin']['status'], 'skipped')
        self.assertFalse(report['checks']['plugin']['context_injection_verified'])


if __name__ == '__main__':
    unittest.main()
