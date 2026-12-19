#!/usr/bin/env python3
"""Read-only deployment checks. No package installation or service management."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import sys


def reject_symlinks(path):
    path = Path(path).absolute()
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('symlink path')


def private_write(destination, data):
    """Atomic private write; never follow a pre-existing symlink."""
    import tempfile
    destination = Path(destination)
    reject_symlinks(destination)
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), 0o600)
            reject_symlinks(destination)
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)


def backup_existing(destination, backup):
    destination, backup = Path(destination), Path(backup)
    for path in (destination, backup):
        reject_symlinks(path)
    if destination.exists() and not backup.exists():
        private_write(backup, destination.read_bytes())


def copy_with_backup(source, destination, backup):
    """Refuse symlink traversal; preserve the first original with mode 0600."""
    source = Path(source)
    reject_symlinks(source)
    backup_existing(destination, backup)
    private_write(destination, source.read_bytes())


def plugin_enabled(rows, name):
    """JSON status, not a substring of the human-facing Rich table."""
    if not isinstance(rows, list):
        return False
    matches = [r for r in rows if isinstance(r, dict) and r.get('name') == name]
    return len(matches) == 1 and matches[0].get('status') == 'enabled'


def check_mcp(config, probe):
    """A saved name or disabled configuration is not a usable MCP."""
    if not isinstance(config, dict) or config.get('enabled', True) is not True:
        return {'ok': False, 'reason': 'missing_or_disabled'}
    try:
        result = probe('blitzstrike', config)
        ok = (result.get('initialized') is True
              and type(result.get('tool_count')) is int and result['tool_count'] > 0
              and result.get('call_ok') is True)
        return {'ok': ok, 'reason': 'ready' if ok else 'handshake_tools_or_call_failed',
                'tool_count': result.get('tool_count', 0)}
    except Exception:
        # Server exceptions can include environment values. Do not serialize them.
        return {'ok': False, 'reason': 'probe_failed'}


def mcp_call_ok(reply):
    # MCP SDK 2.x uses snake_case; 1.x uses camelCase. Missing flags fail closed.
    value = getattr(reply, 'is_error', getattr(reply, 'isError', None))
    return value is False


def probe_mcp(name, config):
    """Initialize, discover tools and call a fixed read-only status tool."""
    import asyncio
    from tools.mcp_tool_discovery import _connect_server
    from tools.mcp_tool_loop import _ensure_mcp_loop, _run_on_mcp_loop
    from tools.mcp_tool_lifecycle import _stop_mcp_loop_if_idle

    async def run():
        server = await asyncio.wait_for(_connect_server(name, config), timeout=30)
        try:
            tools = server._tools
            names = {t.name for t in tools}
            call_ok = False
            if 'blitz_status' in names:
                reply = await asyncio.wait_for(server.session.call_tool('blitz_status', {}), timeout=15)
                call_ok = mcp_call_ok(reply)
            return {'initialized': server.initialize_result is not None,
                    'tool_count': len(tools), 'call_ok': call_ok}
        finally:
            await server.shutdown()

    _ensure_mcp_loop()
    try:
        return _run_on_mcp_loop(run(), timeout=60)
    finally:
        _stop_mcp_loop_if_idle()


def check_frontmatter(root):
    import re
    try:
        import hermes_yaml as yaml
    except ImportError:
        try:
            import yaml
        except ImportError:
            return {'ok': False, 'reason': 'yaml_unavailable'}
    paths = sorted(root.rglob('SKILL.md'))
    if not paths:
        return {'ok': False, 'reason': 'no_skills'}
    broken = 0
    for path in paths:
        try:
            match = re.match(r'^---\s*\n(.*?)\n---', path.read_text(encoding='utf-8'), re.S)
            data = yaml.safe_load(match.group(1)) if match else None
            if not isinstance(data, dict) or not str(data.get('description', '')).strip():
                broken += 1
        except (OSError, ValueError, yaml.YAMLError):
            broken += 1
    return {'ok': broken == 0, 'reason': 'parsed' if broken == 0 else 'invalid_frontmatter',
            'count': len(paths), 'invalid': broken}


DEPENDENCIES = {
    'go': ['version'], 'subfinder': ['-version'], 'httpx': ['-version'],
    'naabu': ['-version'], 'nmap': ['--version'], 'nuclei': ['-version'],
    'mihomo': ['-v'],
}


def resolve_paths():
    home = Path(os.environ.get('HERMES_HOME', str(Path.home() / '.hermes'))).expanduser().resolve()
    repo = Path(os.environ.get('HERMESYF_REPO', os.environ.get('INSTALL_DIR',
                str(Path(__file__).resolve().parents[1])))).expanduser().resolve()
    # Default deployment keeps the legacy tools path; profiles get their own tree.
    default_home = (Path.home() / '.hermes').resolve()
    tools_default = Path.home() / 'pentest' if home == default_home else home / 'pentest'
    tools = Path(os.environ.get('PENTEST_DIR', str(tools_default))).expanduser().resolve()
    return {'repo': str(repo), 'home': str(home), 'tools': str(tools)}


def dependency_binary(name):
    """Prefer the installed Go scanner over the unrelated Python httpx client."""
    if name in ('httpx', 'subfinder', 'nuclei', 'naabu'):
        candidate = Path.home() / 'go' / 'bin' / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)


def check_dependencies(which=None, run=subprocess.run):
    which = dependency_binary if which is None else which
    results = {}
    for name, flags in DEPENDENCIES.items():
        binary = which(name)
        entry = {'ok': False, 'reason': 'missing'}
        if binary:
            try:
                result = run([binary, *flags], capture_output=True, text=True, timeout=10)
                output = (result.stdout + result.stderr).strip()
                # The Python HTTP client also ships an executable named httpx.
                identity = name != 'httpx' or 'projectdiscovery' in output.lower()
                entry = {'ok': result.returncode == 0 and bool(output) and identity,
                         'reason': 'version_checked' if result.returncode == 0 and identity and output else 'version_or_identity_failed',
                         'path': binary, 'version': output.splitlines()[0][:160] if output else '',
                         'binary_sha256': hashlib.sha256(Path(binary).read_bytes()).hexdigest() if Path(binary).is_file() else None,
                         'version_sha256': hashlib.sha256(output.encode()).hexdigest()}
            except (OSError, subprocess.SubprocessError):
                entry = {'ok': False, 'reason': 'version_probe_failed', 'path': binary}
        results[name] = entry
    return {'ok': all(r['ok'] for r in results.values()), 'tools': results,
            'note': 'missing tools are not automatically installed'}


def check_proxy():
    # A TCP listener alone is not a working proxy. Check a bounded HTTPS
    # request through CONNECT with certificate verification; never fall back direct.
    import http.client
    host = os.environ.get('YF_PROXY_HOST', '127.0.0.1')
    conn = None
    try:
        port = int(os.environ.get('YF_PROXY_PORT', '7890'))
        conn = http.client.HTTPSConnection(host, port, timeout=5)
        conn.set_tunnel('example.com', 443)
        conn.request('HEAD', '/', headers={'Host': 'example.com'})
        reply = conn.getresponse()
        ok = 200 <= reply.status < 400
        return {'ok': ok, 'reason': 'https_via_proxy' if ok else 'proxy_request_failed',
                'egress_verified': ok, 'global_egress_enforced': False}
    except (OSError, ValueError, OverflowError, http.client.HTTPException):
        return {'ok': False, 'reason': 'proxy_unavailable', 'egress_verified': False,
                'global_egress_enforced': False}
    finally:
        if conn is not None:
            conn.close()


def check_manifest(home):
    try:
        record = json.loads((home / 'mcp-install-manifest.json').read_text())
        root = Path(record['blitzstrike_dir'])
        sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
        ok = (record.get('home') == str(home)
              and sha(root / 'dist/index.js') == record['bundle_sha256']
              and record['lockfile'] in ('bun.lock', 'bun.lockb', 'runtime.bun.lock')
              and sha(root / record['lockfile']) == record['lock_sha256']
              and sha(Path(record['bun_path'])) == record['bun_sha256'])
        return {'ok': ok, 'reason': 'hashes_match' if ok else 'manifest_mismatch'}
    except (OSError, ValueError, KeyError, TypeError):
        return {'ok': False, 'reason': 'manifest_missing_or_invalid'}


def mcp_matches_manifest(config, record):
    if not isinstance(config, dict):
        return False
    return (config.get('command') == record.get('bun_path')
            and config.get('args') == [str(Path(record['blitzstrike_dir']) / 'dist/index.js'), 'serve', '--mcp']
            and not config.get('url') and not config.get('env'))


def check_layout(paths):
    repo, home, tools = (Path(paths[k]) for k in ('repo', 'home', 'tools'))
    needed = [repo / 'yf_tools/task_contract.py', repo / 'yf_tools/assessment_run.py',
              tools / 'kickoff.py', tools / 'recon_pipeline.py', tools / 'skill_index.json',
              home / 'memories/MEMORY.md', home / 'memories/USER.md']
    missing = [str(p) for p in needed if not p.is_file() or p.stat().st_size == 0]
    return {'ok': not missing, 'missing': missing}


def check_plugin(repo):
    result = subprocess.run([sys.executable, str(repo / 'hermes'), 'plugins', 'list', '--json'],
                            capture_output=True, text=True, timeout=45, cwd=repo)
    if result.returncode:
        return {'ok': False, 'reason': 'plugin_list_failed'}
    try:
        enabled = plugin_enabled(json.loads(result.stdout), 'yufeng-armor')
    except ValueError:
        enabled = False
    return {'ok': enabled, 'reason': 'enabled' if enabled else 'not_enabled',
            'context_injection_verified': False}


def check_mcp_installation(home):
    """Installed MCP must initialize, list tools and pass its read-only call."""
    if not check_manifest(home)['ok']:
        return {'ok': False, 'reason': 'unverified_install_manifest'}
    try:
        import hermes_yaml as yaml
    except ImportError:
        import yaml
    config = yaml.safe_load((home / 'config.yaml').read_text()) or {}
    record = json.loads((home / 'mcp-install-manifest.json').read_text())
    entry = config.get('mcp_servers', {}).get('blitzstrike')
    ok = (isinstance(entry, dict) and entry.get('enabled', True) is True
          and mcp_matches_manifest(entry, record))
    if not ok:
        return {'ok': False, 'reason': 'mcp_manifest_mismatch'}
    result = check_mcp(entry, probe_mcp)
    return {**result, 'runtime_verified': result['ok']}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--plugin-status', metavar='NAME')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--installation', action='store_true',
                    help='Check installation only; model, network and proxy remain pending, not ready')
    ap.add_argument('--paths-shell', action='store_true')
    ap.add_argument('--sections', default=None)
    args = ap.parse_args(argv)
    if args.plugin_status:
        try:
            return 0 if plugin_enabled(json.load(sys.stdin), args.plugin_status) else 1
        except (ValueError, TypeError):
            return 1
    paths = resolve_paths()
    if args.paths_shell:
        for key, var in (('repo', 'HERMESYF_REPO'), ('home', 'HERMES_HOME'), ('tools', 'PENTEST_DIR')):
            print(f'export {var}={shlex.quote(paths[key])}')
        return 0
    sys.path.insert(0, paths['repo'])
    checks = {}
    sections = args.sections or ('dependencies,layout,frontmatter,plugin,manifest,mcp'
                                if args.installation else
                                'dependencies,layout,frontmatter,plugin,proxy,manifest,mcp')
    for section in sections.split(','):
        try:
            if args.installation and section in ('model', 'proxy', 'network'):
                continue
            elif section == 'dependencies':
                checks[section] = check_dependencies()
            elif section == 'frontmatter':
                checks[section] = check_frontmatter(Path(paths['home']) / 'skills')
            elif section == 'manifest':
                checks[section] = check_manifest(Path(paths['home']))
            elif section == 'layout':
                checks[section] = check_layout(paths)
            elif section == 'proxy':
                checks[section] = check_proxy()
            elif section == 'plugin':
                if args.installation and os.environ.get('YF_INSTALL_RESEARCH_CONTEXT') == '0':
                    checks[section] = {'ok': True, 'status': 'skipped', 'reason': 'explicitly_disabled',
                                       'context_injection_verified': False}
                else:
                    checks[section] = check_plugin(Path(paths['repo']))
            elif section == 'mcp':
                if args.installation:
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        checks[section] = check_mcp_installation(Path(paths['home']))
                    continue
                # Do not print config, headers, environment or server response bodies.
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    if not check_manifest(Path(paths['home']))['ok']:
                        checks[section] = {'ok': False, 'reason': 'unverified_install_manifest'}
                        continue
                    try:
                        import hermes_yaml as yaml
                    except ImportError:
                        import yaml
                    config = yaml.safe_load((Path(paths['home']) / 'config.yaml').read_text()) or {}
                    entry = config.get('mcp_servers', {}).get('blitzstrike')
                    record = json.loads((Path(paths['home']) / 'mcp-install-manifest.json').read_text())
                    checks[section] = (check_mcp(entry, probe_mcp) if mcp_matches_manifest(entry, record)
                                       else {'ok': False, 'reason': 'mcp_manifest_mismatch'})
            else:
                checks[section] = {'ok': False, 'reason': 'unknown_section'}
        except Exception:
            checks[section] = {'ok': False, 'reason': 'check_failed'}
    report = {'ok': bool(checks) and all(c['ok'] for c in checks.values()),
              'paths': paths, 'checks': checks, 'scope': 'deployment_readiness_not_assessment_acceptance'}
    if args.installation:
        for check in checks.values():
            check.setdefault('status', 'installed' if check['ok'] else 'failed')
        for name in ('model', 'proxy', 'network'):
            checks[name] = {'ok': False, 'status': 'pending',
                            'reason': 'user_configuration_or_runtime_not_verified'}
        report.update(mode='installation', installed=report['ok'], ready=False,
                      scope='installation_only_not_runtime_readiness')
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        for name, check in checks.items():
            label = 'PENDING' if check.get('status') == 'pending' else ('PASS' if check['ok'] else 'FAIL')
            print(f"[{label}] {name}: {check.get('reason', '')}")
        if args.installation:
            print('Installation passed; runtime readiness pending' if report['ok'] else 'Installation failed')
        else:
            print('Deployment readiness passed' if report['ok'] else 'Deployment readiness failed')
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
