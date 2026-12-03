"""Real subprocess regressions for scanner precedence and setup PATH persistence."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]


class RuntimePathTests(unittest.TestCase):
    def test_default_scanner_install_survives_pm_dependency_activation(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            home = Path(temp)
            cache = home / '.cache/hermesyf/dependencies'
            cache.mkdir(parents=True)
            archive = home / 'httpx.zip'
            with zipfile.ZipFile(archive, 'w') as stream:
                stream.writestr('httpx', '#!/bin/sh\necho "Current Version: v1.12.0"\n')
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            archive.rename(cache / (digest + '.archive'))
            manifest = home / 'manifest.json'
            manifest.write_text(json.dumps({'schema_version': 1, 'tools': {'httpx': {
                'version': '1.12.0', 'assets': {'linux-amd64': {
                    'sha256': digest, 'url': 'https://invalid.example/httpx.zip',
                    'member': 'httpx', 'format': 'zip'}}}}}))
            env = {**os.environ, 'HOME': str(home), 'HERMES_HOME': str(home / '.hermes'),
                   'PATH': '/usr/bin:/bin', 'PYTHONPATH': str(ROOT)}
            result = subprocess.run([sys.executable, '-S', str(ROOT / 'scripts/bootstrap_dependencies.py'),
                                     '--install', '--manifest', str(manifest), '--json'],
                                    env=env, text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['tools']['httpx']['path'], str(home / 'go/bin/httpx'))
            self.activate_and_check(home, env, managed=True)

    def test_unrelated_upstream_checkout_keeps_venv_precedence(self):
        self.scanner_opt_in_case(managed=False, valid=True)

    def test_invalid_user_httpx_does_not_gain_precedence(self):
        self.scanner_opt_in_case(managed=True, valid=False)

    def scanner_opt_in_case(self, managed, valid):
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            home = Path(temp)
            binary = home / 'go/bin/httpx'
            binary.parent.mkdir(parents=True)
            binary.write_text('#!/bin/sh\necho "' + ('Current Version: v1.12.0' if valid else 'Python httpx 0.28.0') + '"\n')
            binary.chmod(0o755)
            env = {**os.environ, 'HOME': str(home), 'HERMES_HOME': str(home / '.hermes'),
                   'PATH': '/usr/bin:/bin', 'PYTHONPATH': str(ROOT)}
            self.activate_and_check(home, env, managed=managed, valid=valid)

    def activate_and_check(self, home, env, managed, valid=True):
        repo = home / 'repo'
        key = hashlib.sha256(str(repo.resolve()).encode()).hexdigest()[:16]
        venv = Path(env['HERMES_HOME']) / 'installs' / key / 'environments/test/venv'
        site = venv / f'lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages'
        site.mkdir(parents=True)
        (venv / 'bin').mkdir()
        shadow = venv / 'bin/httpx'
        shadow.write_text('#!/bin/sh\necho "Python HTTPX, not ProjectDiscovery"\n')
        shadow.chmod(0o755)
        (venv / 'pyvenv.cfg').write_text('home = fixture\n')
        # Real PM committed selection, not an unselected legacy in-tree venv.
        code_state = ('from pathlib import Path; from pm.environments import install_state_dir; '
                      'import json,sys; p=install_state_dir(Path(sys.argv[1])); '
                      'p.mkdir(parents=True, exist_ok=True); (p/"facts.json").write_text(json.dumps('
                      '{"schema":1,"packages":{"venv":{"environment":sys.argv[2]}}}))')
        subprocess.run([sys.executable, '-S', '-c', code_state, str(repo), str(venv)], env=env, check=True)
        checkout = repo / '.hermes/bin'
        checkout.mkdir(parents=True)
        # Fork-only manifest explicitly opts this checkout into scanner activation.
        if managed:
            (repo / 'deploy').mkdir()
            (repo / 'deploy/versions.json').write_bytes((ROOT / 'deploy/versions.json').read_bytes())
        code = ('import os,sys,shutil,json; from pathlib import Path; '
                'from pm.environments import activate_dependencies; '
                'activate_dependencies(Path(sys.argv[1])); '
                'print(json.dumps({"httpx":shutil.which("httpx"),"path":os.environ["PATH"]}))')
        result = subprocess.run([sys.executable, '-S', '-c', code, str(repo)],
                                env=env, text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        expected = home / 'go/bin/httpx' if managed and valid else shadow
        self.assertEqual(data['httpx'], str(expected))
        self.assertEqual(data['path'].split(os.pathsep)[0], str(checkout))


class SetupPathTests(unittest.TestCase):
    def test_setup_persists_path_even_when_deploy_already_prepended_it(self):
        script = (ROOT / 'setup-hermes.sh').read_text()
        start = script.index('if [ "$os" != win32 ]; then', script.index('# Publish user-facing launchers'))
        end = script.index('# Seed bundled skills', start)
        snippet = script[start:end]
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            home = Path(temp)
            rc = home / '.bashrc'
            # A comment must not fool persistence detection either.
            rc.write_text('# old suggestion: ~/.local/bin\n')
            binary = home / '.local/bin/hermes'
            binary.parent.mkdir(parents=True)
            binary.write_text('#!/bin/sh\nprintf "hermes-fixture\\n"\n')
            binary.chmod(0o755)
            env = {**os.environ, 'HOME': str(home), 'SHELL': '/bin/bash',
                   'PATH': str(binary.parent) + ':/usr/bin:/bin'}
            for _ in range(2):
                result = subprocess.run(['/bin/bash', '-c', 'set -e; os=linux; ' + snippet],
                                        env=env, capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('source', result.stdout, 'installer must explain how to update the parent shell')
            env['PATH'] = '/usr/bin:/bin'
            fresh = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-c',
                                    '. "$HOME/.bashrc"; command -v hermes; hermes'],
                                   env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(fresh.returncode, 0, fresh.stderr)
            self.assertEqual(fresh.stdout.splitlines(), [str(binary), 'hermes-fixture'])
            self.assertEqual(rc.read_text().count('export PATH='), 1)


if __name__ == '__main__':
    unittest.main()
