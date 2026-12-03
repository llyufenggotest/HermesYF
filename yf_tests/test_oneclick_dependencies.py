"""Stdlib-only dependency bootstrap acceptance tests; fixtures never touch live tools."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / 'scripts/bootstrap_dependencies.py'


def helper():
    if not HELPER.is_file():
        raise AssertionError('stdlib dependency bootstrap helper is missing')
    spec = importlib.util.spec_from_file_location('dependency_bootstrap', HELPER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DependencyBootstrapTests(unittest.TestCase):
    def test_manifest_has_verified_fixed_versions_on_both_architectures(self):
        h = helper()
        manifest = h.load_manifest(ROOT / 'deploy/versions.json')
        expected = {'bun': '1.4.5', 'go': '1.27.4', 'nuclei': '3.11.1',
                    'subfinder': '2.17.0', 'httpx': '1.12.0', 'naabu': '2.7.0', 'mihomo': '1.19.34'}
        self.assertEqual({n: s['version'] for n, s in manifest['tools'].items()}, expected)
        for name, spec in manifest['tools'].items():
            self.assertTrue(spec['source'].startswith('https://'))
            self.assertEqual(set(spec['assets']), {'linux-amd64', 'linux-arm64'})
            for asset in spec['assets'].values():
                self.assertRegex(asset['sha256'], r'^[0-9a-f]{64}$')
                self.assertTrue(asset['url'].startswith('https://'))
                self.assertNotIn('/latest/', asset['url'])
        self.assertEqual(h.platform_key('Linux', 'x86_64'), 'linux-amd64')
        self.assertEqual(h.platform_key('Linux', 'aarch64'), 'linux-arm64')
        with self.assertRaises(ValueError):
            h.platform_key('Darwin', 'arm64')
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            path = Path(temp) / 'bad.json'
            manifest['tools']['bun']['assets']['linux-amd64']['sha256'] = 'invented'
            path.write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                h.load_manifest(path)


class ArchiveSafetyTests(unittest.TestCase):
    def test_safe_extract_rejects_traversal_links_and_limits_expansion(self):
        import tarfile
        import zipfile
        h = helper()
        self.assertTrue(callable(getattr(h, 'safe_extract', None)), 'safe extractor is missing')
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            for member in ('../escape', '/absolute', 'go/../../escape', 'a\\escape'):
                archive = root / 'bad.zip'
                with zipfile.ZipFile(archive, 'w') as z:
                    z.writestr(member, b'bad')
                with self.assertRaises(ValueError):
                    h.safe_extract(archive, root / 'output', 'zip')
            archive = root / 'links.tar.gz'
            with tarfile.open(archive, 'w:gz') as tar:
                info = tarfile.TarInfo('go/bin/go')
                info.type, info.linkname = tarfile.SYMTYPE, '/etc/passwd'
                tar.addfile(info)
            with self.assertRaises(ValueError):
                h.safe_extract(archive, root / 'output', 'tar.gz')
            archive = root / 'good.zip'
            with zipfile.ZipFile(archive, 'w') as z:
                z.writestr('tool', b'hello')
            with self.assertRaises(ValueError):
                h.safe_extract(archive, root / 'too-big', 'zip', max_bytes=4)
            h.safe_extract(archive, root / 'good', 'zip')
            self.assertEqual((root / 'good/tool').read_bytes(), b'hello')
            target = root / 'symlink-target'
            target.mkdir()
            (root / 'linked').symlink_to(target, target_is_directory=True)
            with self.assertRaises(ValueError):
                h.safe_extract(archive, root / 'linked', 'zip')


class BinaryInstallTests(unittest.TestCase):
    def test_cached_archive_is_verified_then_atomically_installed_and_preserved(self):
        import hashlib
        import zipfile
        h = helper()
        self.assertTrue(callable(getattr(h, 'install_tool', None)), 'verified installer is missing')
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            binary = b'#!/bin/sh\necho "projectdiscovery.io Current Version: v1.12.0"\n'
            archive = root / 'httpx.zip'
            with zipfile.ZipFile(archive, 'w') as z:
                z.writestr('httpx', binary)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            spec = {'version': '1.12.0'}
            asset = {'url': 'https://invalid.example/httpx.zip', 'sha256': digest, 'format': 'zip', 'member': 'httpx'}
            cache = root / 'cache'
            cache.mkdir()
            (cache / (digest + '.archive')).write_bytes(archive.read_bytes())
            kwargs = {'bin_dir': root / 'bin', 'cache_dir': cache, 'home': root, 'search_path': ''}
            result = h.install_tool('httpx', spec, asset, **kwargs)
            self.assertEqual(result['status'], 'installed')
            self.assertEqual(result['sha256'], hashlib.sha256(binary).hexdigest())
            self.assertEqual((root / 'bin/httpx').read_bytes(), binary)
            original = (root / 'bin/httpx').stat().st_ino
            result = h.install_tool('httpx', spec, asset, **kwargs)
            self.assertEqual(result['status'], 'preserved')
            self.assertEqual((root / 'bin/httpx').stat().st_ino, original)
            (root / 'bin/httpx').write_text('#!/bin/sh\necho "httpx version 0.28.0"\n')
            self.assertFalse(h.probe_tool('httpx', root / 'bin/httpx', spec['version'])['ok'])
            (cache / (digest + '.archive')).write_bytes(b'corrupt')
            with self.assertRaisesRegex(ValueError, 'SHA256'):
                h.install_tool('httpx', spec, asset, **kwargs)
            self.assertIn('0.28.0', (root / 'bin/httpx').read_text())


class CliTests(unittest.TestCase):
    def test_check_json_is_stdlib_only_and_marks_missing_configuration_pending(self):
        import subprocess
        import sys
        h = helper()
        self.assertTrue(callable(getattr(h, 'main', None)), 'dependency CLI is missing')
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            env = {'HOME': temp, 'PATH': temp, 'HERMES_HOME': temp}
            result = subprocess.run([sys.executable, '-I', '-S', str(HELPER), '--check', '--json', '--tools', 'bun,mihomo'],
                                    env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            data = json.loads(result.stdout)
            self.assertFalse(data['ok'])
            self.assertEqual(data['configuration']['proxy']['status'], 'pending_user_configuration')
            self.assertEqual(data['configuration']['model']['status'], 'not_managed')
            self.assertEqual(set(data['tools']), {'bun', 'mihomo'})
            self.assertEqual(list(Path(temp).iterdir()), [])
            result = subprocess.run([sys.executable, '-I', '-S', str(HELPER), '--check', '--json', '--tools', 'bun', '--templates'],
                                    env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(result.stdout)['templates']['status'], 'missing')


class PreservationTests(unittest.TestCase):
    def test_running_mihomo_is_never_replaced_even_if_version_probe_fails(self):
        import shutil
        import subprocess
        import sys
        import time
        h = helper()
        self.assertTrue(callable(getattr(h, 'running_binary', None)), 'running-process protection is missing')
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            binary = root / 'bin/mihomo'
            binary.parent.mkdir()
            shutil.copy2(sys.executable, binary)
            process = subprocess.Popen([str(binary), '-c', 'import time; time.sleep(30)'])
            try:
                for _ in range(100):
                    if h.running_binary(binary):
                        break
                    time.sleep(0.01)
                self.assertTrue(h.running_binary(binary))
                original = h.sha256(binary)
                result = h.install_tool('mihomo', {'version': '1.19.34'}, {}, root / 'bin', root / 'cache', root, search_path='')
                self.assertEqual(result['status'], 'preserved_running')
                self.assertEqual(result['sha256'], original)
                self.assertEqual(h.sha256(binary), original)
            finally:
                process.terminate()
                process.wait(timeout=5)


class DownloadTests(unittest.TestCase):
    def test_download_retries_are_bounded_and_bad_hash_is_never_installed(self):
        import hashlib
        import io
        h = helper()
        self.assertTrue(callable(getattr(h, 'fetch_archive', None)), 'download helper is missing')
        calls = []
        def flaky(request, timeout):
            calls.append(timeout)
            if len(calls) < 3:
                raise OSError('temporary network failure')
            return io.BytesIO(b'verified archive')
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            asset = {'url': 'https://example.invalid/release.zip',
                     'sha256': hashlib.sha256(b'verified archive').hexdigest()}
            result = h.fetch_archive(asset, root, opener=flaky, sleep=lambda _: None)
            self.assertEqual(result.read_bytes(), b'verified archive')
            self.assertEqual(len(calls), 3)
            calls.clear()
            def broken(request, timeout):
                calls.append(timeout)
                raise OSError('offline')
            with self.assertRaises(RuntimeError):
                h.fetch_archive(asset, root / 'offline', opener=broken, sleep=lambda _: None, retries=2)
            self.assertEqual(len(calls), 2)
            self.assertEqual(list((root / 'offline').iterdir()), [])
            with self.assertRaisesRegex(ValueError, 'SHA256'):
                h.fetch_archive(asset, root / 'bad', opener=lambda *a, **k: io.BytesIO(b'wrong archive'))
            self.assertEqual(list((root / 'bad').iterdir()), [])
            for retries in (0, 6):
                with self.assertRaises(ValueError):
                    h.fetch_archive(asset, root / 'bad', retries=retries)

    def test_archive_member_requires_relative_path(self):
        h = helper()
        manifest = json.loads((ROOT / 'deploy/versions.json').read_text())
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            path = Path(temp) / 'manifest.json'
            for member in ('../outside', '/absolute', 'a\\escape'):
                manifest['tools']['bun']['assets']['linux-amd64']['member'] = member
                path.write_text(json.dumps(manifest))
                with self.assertRaises(ValueError):
                    h.load_manifest(path)


class TemplateTests(unittest.TestCase):
    def test_templates_install_verified_tree_and_preserve_existing_custom_templates(self):
        import hashlib
        import io
        import tarfile
        h = helper()
        self.assertTrue(callable(getattr(h, 'install_templates', None)), 'pinned template installer is missing')
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            archive = root / 'templates.tar.gz'
            with tarfile.open(archive, 'w:gz') as tar:
                data = b'id: fixture\n'
                entry = tarfile.TarInfo('nuclei-templates-1.0.0/http/test.yaml')
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            cache = root / 'cache'
            cache.mkdir()
            (cache / (digest + '.archive')).write_bytes(archive.read_bytes())
            spec = {'version': '1.0.0', 'url': 'https://invalid.example/templates.tar.gz',
                    'sha256': digest, 'format': 'tar.gz', 'tree': 'nuclei-templates-1.0.0'}
            result = h.install_templates(spec, root / 'templates', cache)
            self.assertEqual(result['status'], 'installed')
            self.assertEqual((root / 'templates/http/test.yaml').read_bytes(), data)
            (root / 'templates/custom.yaml').write_text('custom')
            result = h.install_templates(spec, root / 'templates', cache)
            self.assertEqual(result['status'], 'preserved_existing')
            self.assertEqual((root / 'templates/custom.yaml').read_text(), 'custom')


class RetryReadTests(unittest.TestCase):
    def test_truncated_response_body_is_retried_with_bound(self):
        import hashlib
        import http.client
        import io
        h = helper()
        calls = []
        class Truncated(io.BytesIO):
            def read(self, *args):
                raise http.client.IncompleteRead(b'partial')
        def open_url(*args, **kwargs):
            calls.append(1)
            return Truncated() if len(calls) == 1 else io.BytesIO(b'complete')
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            asset = {'url': 'https://invalid.example/archive', 'sha256': hashlib.sha256(b'complete').hexdigest()}
            try:
                result = h.fetch_archive(asset, Path(temp), opener=open_url, sleep=lambda _: None)
            except http.client.IncompleteRead:
                self.fail('truncated HTTP response escaped bounded retry handler')
            self.assertEqual(len(calls), 2)
            self.assertEqual(result.read_bytes(), b'complete')


class PathConflictTests(unittest.TestCase):
    def test_wrong_httpx_shadow_is_corrected_without_replacing_valid_existing_tool(self):
        h = helper()
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            target, valid = root / 'bin/httpx', root / 'go/bin/httpx'
            target.parent.mkdir(parents=True)
            valid.parent.mkdir(parents=True)
            target.write_text('#!/bin/sh\necho "httpx version 0.28.0"\n')
            target.chmod(0o755)
            valid.write_text('#!/bin/sh\necho "Current Version: v1.12.0"\n')
            valid.chmod(0o755)
            inode = valid.stat().st_ino
            result = h.install_tool('httpx', {'version': '1.12.0'}, {}, root / 'bin', root / 'cache', root, search_path='')
            self.assertEqual(result['status'], 'preserved')
            self.assertTrue(h.probe_tool('httpx', target, '1.12.0')['ok'], 'invalid local HTTPX still shadows valid ProjectDiscovery binary')
            self.assertEqual(valid.stat().st_ino, inode)


if __name__ == '__main__':
    unittest.main()
