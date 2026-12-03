"""Offline deployment logic tests; not a VPS acceptance run.

No private interpreter is discovered or launched. Import-routing unit tests use
explicit doubles (not YAML parsers); real parsing runs with this interpreter.
Without either YAML library, the normal suite asserts yaml_unavailable. Require
real parsing in a separate integration job with an explicitly provisioned Python::

    YF_REQUIRE_YAML=hermes_yaml python -m unittest \\
        yf_tests.test_deployment_hardening.DeploymentHardeningTests.test_real_yaml_backend_or_explicit_dependency_failure -v

CI can install the repository pin, ruamel.yaml==0.18.16, before that command.
Set YF_REQUIRE_YAML=yaml instead to require and exercise a real PyYAML fallback.
"""
import builtins
import importlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / 'scripts/yf_healthcheck.py'


def load_helper():
    if not HELPER.is_file():
        raise AssertionError('deployment health helper is missing')
    spec = importlib.util.spec_from_file_location('yf_deployment_health', HELPER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DeploymentHardeningTests(unittest.TestCase):
    def test_plugin_status_requires_exact_enabled_and_name(self):
        h = load_helper()
        for status in ('not enabled', 'disabled', 'enabled-ish', '', None):
            self.assertFalse(h.plugin_enabled([{'name': 'yufeng-armor', 'status': status}], 'yufeng-armor'))
        self.assertFalse(h.plugin_enabled([{'name': 'other-yufeng-armor', 'status': 'enabled'}], 'yufeng-armor'))
        self.assertTrue(h.plugin_enabled([{'name': 'yufeng-armor', 'status': 'enabled'}], 'yufeng-armor'))
        self.assertFalse(h.plugin_enabled([{'name': 'yufeng-armor', 'status': 'enabled'}, {'name': 'yufeng-armor', 'status': 'disabled'}], 'yufeng-armor'))


    def test_mcp_disabled_and_empty_tools_fail_closed(self):
        h = load_helper()
        called = []
        def probe(name, cfg):
            called.append(name)
            return {'initialized': True, 'tool_count': 2, 'call_ok': True}
        for value in (False, 'false', 0, None):
            result = h.check_mcp({'enabled': value}, probe)
            self.assertFalse(result['ok'])
        self.assertEqual(called, [])
        for result in ({'initialized': False, 'tool_count': 2, 'call_ok': True},
                       {'initialized': True, 'tool_count': 0, 'call_ok': True},
                       {'initialized': True, 'tool_count': 2, 'call_ok': False}):
            self.assertFalse(h.check_mcp({'enabled': True}, lambda n, c: result)['ok'])
        self.assertTrue(h.check_mcp({'enabled': True}, probe)['ok'])
        self.assertFalse(h.check_mcp({'enabled': True}, lambda n, c: (_ for _ in ()).throw(RuntimeError('secret-marker')))['ok'])
        self.assertNotIn('secret-marker', str(h.check_mcp({'enabled': True}, lambda n, c: (_ for _ in ()).throw(RuntimeError('secret-marker')))))


    def test_missing_yaml_fails_without_claiming_frontmatter_pass(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            (root / 'SKILL.md').write_text('---\ndescription: test\n---\n')
            program = ('import sys; sys.path.insert(0, ' + repr(str(ROOT)) + '); '
                       'import importlib.util; s=importlib.util.spec_from_file_location("health", ' + repr(str(HELPER)) + '); '
                       'h=importlib.util.module_from_spec(s); s.loader.exec_module(h); '
                       'from pathlib import Path; import json; print(json.dumps(h.check_frontmatter(Path(' + repr(temp) + '))))')
            result = subprocess.run([sys.executable, '-I', '-S', '-c', program], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {'ok': False, 'reason': 'yaml_unavailable'})

    def test_yaml_import_routing_prefers_hermes_yaml(self):
        # These are import/dispatch doubles, NOT evidence of YAML parsing.
        h = load_helper()
        primary = MagicMock()
        primary.YAMLError = ValueError
        primary.safe_load.return_value = {'description': 'dispatch fixture'}
        real_import = builtins.__import__
        imports = []

        def route(name, *args, **kwargs):
            if name in ('hermes_yaml', 'yaml'):
                imports.append(name)
                if name == 'yaml':
                    raise AssertionError('fallback must not be imported when primary works')
                return primary
            return real_import(name, *args, **kwargs)

        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            (root / 'SKILL.md').write_text('---\ndescription: dispatch fixture\n---\n')
            with patch('builtins.__import__', side_effect=route):
                self.assertEqual(h.check_frontmatter(root),
                                 {'ok': True, 'reason': 'parsed', 'count': 1, 'invalid': 0})
        self.assertEqual(imports, ['hermes_yaml'])
        primary.safe_load.assert_called_once_with('description: dispatch fixture')

    def test_yaml_import_routing_uses_optional_fallback(self):
        h = load_helper()
        fallback = MagicMock()
        fallback.YAMLError = ValueError
        fallback.safe_load.return_value = {'description': 'dispatch fixture'}
        real_import = builtins.__import__
        imports = []

        def route(name, *args, **kwargs):
            if name in ('hermes_yaml', 'yaml'):
                imports.append(name)
                if name == 'hermes_yaml':
                    # Also covers an installed hermes_yaml with missing ruamel.
                    raise ModuleNotFoundError("No module named 'ruamel'", name='ruamel')
                return fallback
            return real_import(name, *args, **kwargs)

        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            skill = root / 'SKILL.md'
            skill.write_text('---\ndescription: dispatch fixture\n---\n')
            with patch('builtins.__import__', side_effect=route):
                self.assertTrue(h.check_frontmatter(root)['ok'])
        self.assertEqual(imports, ['hermes_yaml', 'yaml'])
        fallback.safe_load.assert_called_once_with('description: dispatch fixture')

    def test_yaml_parse_error_never_retries_with_fallback(self):
        h = load_helper()
        primary = MagicMock()
        primary.YAMLError = ValueError
        primary.safe_load.side_effect = ValueError('invalid fixture')
        real_import = builtins.__import__

        def route(name, *args, **kwargs):
            if name == 'hermes_yaml':
                return primary
            if name == 'yaml':
                raise AssertionError('a primary parse error must not trigger fallback')
            return real_import(name, *args, **kwargs)

        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            (root / 'SKILL.md').write_text('---\ndescription: [bad\n---\n')
            with patch('builtins.__import__', side_effect=route):
                self.assertEqual(h.check_frontmatter(root),
                                 {'ok': False, 'reason': 'invalid_frontmatter', 'count': 1, 'invalid': 1})
        primary.safe_load.assert_called_once()


    def test_dependencies_reject_wrong_httpx_and_failed_versions(self):
        h = load_helper()
        def run(args, **kwargs):
            text = 'httpx version 0.28.0' if Path(args[0]).name == 'httpx' else 'v1.0.0'
            return subprocess.CompletedProcess(args, 0, text, '')
        result = h.check_dependencies(which=lambda b: '/fixture/' + b, run=run)
        self.assertFalse(result['ok'])
        self.assertFalse(result['tools']['httpx']['ok'])
        absent = h.check_dependencies(which=lambda b: None, run=run)
        self.assertFalse(absent['ok'])
        self.assertTrue(all(not r['ok'] for r in absent['tools'].values()))

    def test_profile_paths_do_not_default_to_root(self):
        h = load_helper()
        with patch.dict(os.environ, {'HOME': '/fixture/user', 'HERMES_HOME': '/fixture/profile',
                                     'HERMESYF_REPO': str(ROOT)}, clear=True):
            paths = h.resolve_paths()
        self.assertEqual(paths['home'], '/fixture/profile')
        self.assertEqual(paths['tools'], '/fixture/profile/pentest')
        self.assertEqual(paths['repo'], str(ROOT))

    def test_deploy_scripts_have_fail_closed_supply_chain_guards(self):
        deploy = (ROOT / 'deploy.sh').read_text()
        blitz = (ROOT / 'install-blitzstrike.sh').read_text()
        persona = (ROOT / 'install-yufeng.sh').read_text()
        check = (ROOT / 'scripts/deploy_check.sh').read_text()
        self.assertNotIn('reset --hard', deploy)
        self.assertNotIn('credential.helper store', deploy)
        self.assertNotIn('rm -rf "$INSTALL_DIR"', deploy + blitz)
        self.assertNotIn('bun.sh/install', blitz)
        self.assertIn('--frozen-lockfile', blitz)
        self.assertIn('BLITZSTRIKE_REF', blitz)
        self.assertIn('BUN_VERSION', blitz)
        self.assertIn('manifest', blitz)
        self.assertNotIn('|| echo', deploy)
        self.assertIn('--sections dependencies', deploy)
        self.assertIn('backup', persona)
        self.assertNotIn('/root/pentest', persona)
        self.assertNotIn('grep -q "enabled"', persona + check)
        self.assertIn('yf_healthcheck.py', check)
        self.assertNotIn('StrictHostKeyChecking=no', check)

    def test_healthcheck_cli_json_missing_dependencies_is_nonzero(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            env = {'PATH': temp, 'HOME': temp, 'HERMES_HOME': temp, 'HERMESYF_REPO': str(ROOT)}
            result = subprocess.run([sys.executable, str(HELPER), '--json', '--sections', 'dependencies'],
                                    env=env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertFalse(data['ok'])
        self.assertFalse(data['checks']['dependencies']['ok'])


    def test_deployment_wrapper_propagates_check_failure(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            fake = Path(temp) / 'python'
            fake.write_text('#!/bin/sh\nexit 23\n')
            fake.chmod(0o700)
            result = subprocess.run(['bash', str(ROOT / 'scripts/deploy_check.sh'), '--json'],
                                    env={**os.environ, 'YF_PYTHON': str(fake), 'HERMESYF_REPO': str(ROOT)},
                                    capture_output=True, text=True)
        self.assertEqual(result.returncode, 23)
        self.assertNotIn('passed', result.stdout)

    def test_backup_preserves_original_and_rejects_symlinks(self):
        h = load_helper()
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            src, dst, backup = root / 'new', root / 'old', root / 'backup'
            src.write_text('new')
            dst.write_text('customized')
            h.copy_with_backup(src, dst, backup)
            self.assertEqual(dst.read_text(), 'new')
            self.assertEqual(backup.read_text(), 'customized')
            dst.unlink()
            dst.symlink_to(src)
            with self.assertRaises(ValueError):
                h.copy_with_backup(src, dst, root / 'backup2')


    def test_real_yaml_backend_or_explicit_dependency_failure(self):
        # Import actual libraries in the current interpreter: never substitute a
        # parser double or silently select a machine-private managed runtime.
        h = load_helper()
        required = os.environ.get('YF_REQUIRE_YAML', '')
        self.assertIn(required, ('', 'hermes_yaml', 'yaml'), 'unknown required YAML backend')
        available = {}
        for name in ('hermes_yaml', 'yaml'):
            try:
                available[name] = importlib.import_module(name)
            except ImportError:
                pass
        if required:
            self.assertIn(required, available,
                          f'{required} must really import in {sys.executable}; install its pinned dependency')
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            if not available:
                for content in (None, '---\ndescription: [bad\n---\n',
                                '---\ndescription: valid fixture\n---\n'):
                    if content is not None:
                        (root / 'SKILL.md').write_text(content)
                    self.assertEqual(h.check_frontmatter(root),
                                     {'ok': False, 'reason': 'yaml_unavailable'})
                result = subprocess.run([sys.executable, str(HELPER), '--json', '--sections', 'frontmatter'],
                                        env={**os.environ, 'HERMES_HOME': temp, 'HERMESYF_REPO': str(ROOT)},
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(json.loads(result.stdout)['checks']['frontmatter'],
                                 {'ok': False, 'reason': 'yaml_unavailable'})
                return
            real_import = builtins.__import__
            for name, backend in available.items():
                # For the PyYAML case, only hide the primary import; the parser
                # and all of its returned data/errors are the installed library.
                def route(module_name, *args, **kwargs):
                    if name == 'yaml' and module_name == 'hermes_yaml':
                        raise ModuleNotFoundError('primary intentionally unavailable', name='hermes_yaml')
                    return real_import(module_name, *args, **kwargs)

                with self.subTest(backend=name), patch('builtins.__import__', side_effect=route):
                    skill = root / 'SKILL.md'
                    skill.unlink(missing_ok=True)
                    self.assertEqual(h.check_frontmatter(root), {'ok': False, 'reason': 'no_skills'})
                    skill.write_text('---\ndescription: [bad\n---\n')
                    self.assertEqual(h.check_frontmatter(root),
                                     {'ok': False, 'reason': 'invalid_frontmatter', 'count': 1, 'invalid': 1})
                    for content in ('no frontmatter', '---\n- not a mapping\n---\n',
                                    '---\ndescription: ""\n---\n'):
                        skill.write_text(content)
                        self.assertEqual(h.check_frontmatter(root)['reason'], 'invalid_frontmatter')
                    # YAML block scalars and booleans exercise real parsing, not
                    # a regex/check of the fixture's description line.
                    content = '---\ndescription: |\n  real YAML fixture\n  second line\nenabled: yes\n---\n'
                    skill.write_text(content)
                    data = backend.safe_load(content.split('---')[1])
                    self.assertEqual(data['description'], 'real YAML fixture\nsecond line\n')
                    self.assertIs(data['enabled'], True)
                    self.assertEqual(h.check_frontmatter(root),
                                     {'ok': True, 'reason': 'parsed', 'count': 1, 'invalid': 0})
                    # Shared Hermes policy rejects duplicate keys; accepting them
                    # with PyYAML would hide a primary/fallback priority regression.
                    if name == 'hermes_yaml':
                        skill.write_text('---\ndescription: first\ndescription: second\n---\n')
                        self.assertEqual(h.check_frontmatter(root)['reason'], 'invalid_frontmatter')

    def test_plugin_status_cli_is_exact(self):
        for status, expected in (('enabled', 0), ('not enabled', 1), ('disabled', 1)):
            result = subprocess.run([sys.executable, str(HELPER), '--plugin-status', 'yufeng-armor'],
                                    input=json.dumps([{'name': 'yufeng-armor', 'status': status}]),
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, expected)

    def test_dependencies_positive_versions_do_not_require_targets(self):
        h = load_helper()
        def run(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, 'ProjectDiscovery fixture v1.0.0', '')
        self.assertTrue(h.check_dependencies(which=lambda b: '/fixture/' + b, run=run)['ok'])

    def test_deploy_tools_remain_python_compatible(self):
        # AGENTS and other Python tools invoke these with `python path.py`.
        text = (ROOT / 'install-yufeng.sh').read_text()
        self.assertNotIn("launcher = ('#!/usr/bin/env bash", text)
        self.assertIn('runpy.run_path', text)


    def test_proxy_rejects_auth_failure_and_bad_tunnel(self):
        h = load_helper()
        class Connection:
            def set_tunnel(self, *args, **kwargs):
                pass
            def request(self, *args, **kwargs):
                pass
            def getresponse(self):
                return type('Reply', (), {'status': 407})()
            def close(self):
                pass
        fake_socket = MagicMock()
        fake_socket.__enter__.return_value.recv.return_value = b'HTTP/1.1 407 Proxy Authentication Required\r\n'
        with patch('http.client.HTTPSConnection', return_value=Connection()), patch('socket.create_connection', return_value=fake_socket):
            self.assertFalse(h.check_proxy()['ok'])

    def test_bun_content_pin_is_required_before_execution(self):
        text = (ROOT / 'install-blitzstrike.sh').read_text()
        self.assertIn('BUN_SHA256', text)
        self.assertLess(text.index('sha256sum'), text.index('"$BUN" --version'))


    def test_manifest_rejects_changed_bundle(self):
        h = load_helper()
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            root = Path(temp)
            (root / 'dist').mkdir()
            (root / 'dist/index.js').write_text('changed')
            (root / 'bun.lock').write_text('lock')
            import hashlib
            bun = root / 'bun'
            bun.write_text('runtime')
            sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
            record = {'home': str(root), 'blitzstrike_dir': str(root), 'bundle_sha256': sha(root / 'dist/index.js'),
                      'lockfile': 'bun.lock', 'lock_sha256': sha(root / 'bun.lock'),
                      'bun_path': str(bun), 'bun_sha256': sha(bun)}
            (root / 'mcp-install-manifest.json').write_text(json.dumps(record))
            self.assertTrue(h.check_manifest(root)['ok'])
            (root / 'dist/index.js').write_text('tampered')
            self.assertFalse(h.check_manifest(root)['ok'])

    def test_dependency_timeout_is_not_ready(self):
        h = load_helper()
        def timeout(*args, **kwargs):
            raise subprocess.TimeoutExpired(args[0], 1)
        self.assertFalse(h.check_dependencies(which=lambda b: '/fixture/' + b, run=timeout)['ok'])


    def test_dependency_report_binds_executable_bytes(self):
        h = load_helper()
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            binary = Path(temp) / 'tool'
            binary.write_bytes(b'fixture executable')
            def run(args, **kwargs):
                return subprocess.CompletedProcess(args, 0, 'projectdiscovery fixture v1.0', '')
            report = h.check_dependencies(which=lambda b: str(binary), run=run)
            self.assertTrue(report['ok'])
            self.assertEqual(report['tools']['nmap']['binary_sha256'], __import__('hashlib').sha256(binary.read_bytes()).hexdigest())
            self.assertIn('version', report['tools']['nmap'])


    def test_mcp_actual_class_surface_and_error_aliases(self):
        # Parse the actual constructor without importing network/tool registries.
        import ast
        tree = ast.parse((ROOT / 'tools/mcp_tool.py').read_text())
        klass = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'MCPServerTask')
        init = next(n for n in klass.body if isinstance(n, ast.FunctionDef) and n.name == '__init__')
        attrs = {n.attr for n in ast.walk(init) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == 'self'}
        self.assertTrue({'_tools', 'initialize_result', 'session'} <= attrs)
        discovery = ast.parse((ROOT / 'tools/mcp_tool_discovery.py').read_text())
        connect = next(n for n in discovery.body if isinstance(n, ast.AsyncFunctionDef) and n.name == '_connect_server')
        self.assertIsInstance(connect.returns, ast.Attribute)
        self.assertEqual(getattr(connect.returns, 'attr', None), 'MCPServerTask')
        h = load_helper()
        self.assertFalse(h.mcp_call_ok(type('Reply', (), {'is_error': True})()))
        self.assertFalse(h.mcp_call_ok(type('Reply', (), {'isError': True})()))
        self.assertFalse(h.mcp_call_ok(object()))
        self.assertTrue(h.mcp_call_ok(type('Reply', (), {'is_error': False})()))


    def test_mcp_healthcheck_requires_manifest_before_execution(self):
        h = load_helper()
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temp:
            with patch.dict(os.environ, {'HERMES_HOME': temp, 'HERMESYF_REPO': str(ROOT)}), patch.object(h, 'probe_mcp') as probe, patch('sys.stdout', new=__import__('io').StringIO()):
                self.assertEqual(h.main(['--json', '--sections', 'mcp']), 1)
                probe.assert_not_called()

    def test_checkout_guard_targets_exact_git_root(self):
        for filename in ('deploy.sh', 'install-blitzstrike.sh'):
            text = (ROOT / filename).read_text()
            self.assertIn('--show-toplevel', text)


    def test_mcp_manifest_binds_command_and_bundle(self):
        h = load_helper()
        manifest = {'bun_path': '/fixture/bun', 'blitzstrike_dir': '/fixture/blitz'}
        self.assertFalse(h.mcp_matches_manifest({'command': '/other/bun', 'args': []}, manifest))
        self.assertTrue(h.mcp_matches_manifest({'command': '/fixture/bun', 'args': ['/fixture/blitz/dist/index.js', 'serve', '--mcp']}, manifest))


if __name__ == '__main__':
    unittest.main()
