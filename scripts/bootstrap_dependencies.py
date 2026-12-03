#!/usr/bin/env python3
"""Pinned, stdlib-only user-local dependency installer. Never manages services or secrets."""
import argparse
import gzip
import hashlib
import http.client
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import json
import os
import platform
import re
import shutil
import stat
import tarfile
import zipfile
from pathlib import Path, PurePosixPath


def safe_extract(archive, destination, fmt, max_bytes=1024 * 1024 * 1024, max_members=30000):
    """Manually unpack regular files only; never trust archive paths or modes."""
    destination = Path(destination)
    for parent in (destination, *destination.parents):
        if parent.is_symlink():
            raise ValueError('extraction destination must not contain symlinks')
    destination.mkdir(parents=True, exist_ok=True)
    total = 0
    count = 0

    def target(name, size):
        nonlocal total, count
        path = PurePosixPath(name)
        if not name or '\\' in name or path.is_absolute() or '..' in path.parts:
            raise ValueError('unsafe archive path')
        total += size
        count += 1
        if total > max_bytes or count > max_members:
            raise ValueError('archive expansion limit exceeded')
        out = destination.joinpath(*path.parts)
        if out.is_symlink() or any(p.is_symlink() for p in out.parents):
            raise ValueError('archive destination symlink')
        return out

    def copy(source, out, size):
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open('xb') as stream:
            remaining = size
            while remaining:
                chunk = source.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise ValueError('truncated archive')
                stream.write(chunk)
                remaining -= len(chunk)
        out.chmod(0o755)

    if fmt == 'zip':
        with zipfile.ZipFile(archive) as z:
            for entry in z.infolist():
                mode = entry.external_attr >> 16
                if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ValueError('archive contains non-regular file')
                out = target(entry.filename, entry.file_size)
                if entry.is_dir():
                    out.mkdir(parents=True, exist_ok=True)
                else:
                    with z.open(entry) as source:
                        copy(source, out, entry.file_size)
    elif fmt == 'tar.gz':
        with tarfile.open(archive, 'r:gz') as tar:
            for entry in tar:
                if not (entry.isfile() or entry.isdir()):
                    raise ValueError('archive contains links or special files')
                out = target(entry.name, entry.size)
                if entry.isdir():
                    out.mkdir(parents=True, exist_ok=True)
                else:
                    source = tar.extractfile(entry)
                    if source is None:
                        raise ValueError('archive file has no content')
                    with source:
                        copy(source, out, entry.size)
    elif fmt == 'gz':
        out = target('mihomo', 0)
        with gzip.open(archive, 'rb') as source, out.open('xb') as stream:
            while chunk := source.read(min(1024 * 1024, max_bytes + 1)):
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError('archive expansion limit exceeded')
                stream.write(chunk)
        out.chmod(0o755)
    else:
        raise ValueError('unsupported archive format')


def platform_key(system=None, machine=None):
    system, machine = system or platform.system(), machine or platform.machine()
    arch = {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(machine)
    if system != 'Linux' or not arch:
        raise ValueError('supported platforms: Debian/Ubuntu Linux x86_64 and arm64')
    return 'linux-' + arch


def load_manifest(path):
    manifest = json.loads(Path(path).read_text())
    if manifest.get('schema_version') != 1 or not manifest.get('tools'):
        raise ValueError('invalid dependency manifest schema')
    for name, spec in manifest['tools'].items():
        if not re.fullmatch(r'[a-z][a-z0-9-]*', name) or not re.fullmatch(r'\d+\.\d+\.\d+', spec['version']):
            raise ValueError('invalid fixed tool version')
        for asset in spec['assets'].values():
            if not re.fullmatch(r'[0-9a-f]{64}', asset['sha256']):
                raise ValueError('manifest requires a real SHA256')
            if not asset['url'].startswith('https://') or '/latest/' in asset['url']:
                raise ValueError('manifest requires a fixed HTTPS asset URL')
            member = asset.get('member', '')
            if not member or '\\' in member or PurePosixPath(member).is_absolute() or '..' in PurePosixPath(member).parts:
                raise ValueError('manifest requires a safe relative archive member')
            if asset.get('format') not in ('zip', 'tar.gz', 'gz'):
                raise ValueError('unsupported manifest archive format')
    return manifest


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def probe_tool(name, path, minimum):
    """Offline version probes only, no target requests or daemon starts."""
    path = Path(path)
    if not path.is_file() or not os.access(path, os.X_OK):
        return {'ok': False, 'status': 'missing', 'path': str(path)}
    args = {'bun': ['--version'], 'go': ['version'], 'mihomo': ['-v']}.get(name, ['-version'])
    try:
        result = subprocess.run([str(path), *args], capture_output=True, text=True,
                                timeout=15, env={**os.environ, 'NO_COLOR': '1'})
        output = result.stdout + '\n' + result.stderr
        if name in ('httpx', 'naabu', 'subfinder'):
            pattern = r'Current Version:\s*v?(\d+\.\d+\.\d+)'
        elif name == 'nuclei':
            pattern = r'Nuclei Engine Version:\s*v?(\d+\.\d+\.\d+)'
        elif name == 'go':
            pattern = r'go version go(\d+\.\d+\.\d+)'
        elif name == 'mihomo':
            pattern = r'(?i)mihomo\s+(?:meta\s+)?v?(\d+\.\d+\.\d+)'
        else:
            pattern = r'^\s*(\d+\.\d+\.\d+)\s*$'
        match = re.search(pattern, output, re.MULTILINE)
        # Custom builds of an already-working Mihomo must never be overwritten.
        custom_mihomo = name == 'mihomo' and re.search(r'(?i)mihomo\s+meta\s+custom-[0-9a-f]+', output)
        version = match.group(1) if match else ('custom' if custom_mihomo else None)
        meets = match and tuple(map(int, version.split('.'))) >= tuple(map(int, minimum.split('.')))
        ok = result.returncode == 0 and bool(meets or custom_mihomo)
        return {'ok': ok, 'status': 'valid' if ok else 'invalid_version', 'version': version,
                'path': str(path), 'sha256': sha256(path)}
    except (OSError, subprocess.SubprocessError):
        return {'ok': False, 'status': 'probe_failed', 'path': str(path)}


def running_binary(path):
    """Read /proc only: preserve a live proxy even if its version probe is unusual."""
    path = Path(path)
    if not path.is_file():
        return False
    try:
        processes = Path('/proc').iterdir()
        for process in processes:
            if process.name.isdigit():
                try:
                    if os.path.samefile(process / 'exe', path):
                        return True
                except OSError:
                    pass
    except OSError:
        pass
    return False


def find_tool(name, version, bin_dir, home, search_path=None):
    candidates = [Path(bin_dir) / name, Path(home) / 'go/bin' / name,
                  Path(home) / '.bun/bin' / name]
    for directory in (os.environ.get('PATH', '') if search_path is None else search_path).split(os.pathsep):
        if directory:
            candidates.append(Path(directory) / name)
    seen = set()
    for path in candidates:
        if str(path) not in seen:
            seen.add(str(path))
            if name == 'mihomo' and running_binary(path):
                return {'ok': True, 'status': 'preserved_running', 'version': 'running_unprobed',
                        'path': str(path), 'sha256': sha256(path)}
            result = probe_tool(name, path, version)
            if result['ok']:
                return result
    return {'ok': False, 'status': 'missing_or_invalid', 'path': None}


def fetch_archive(asset, cache_dir, retries=3, timeout=60, opener=None, sleep=time.sleep):
    """urllib honors HTTP(S)_PROXY and NO_PROXY; retries and reads are bounded."""
    if not 1 <= retries <= 5:
        raise ValueError('retries must be between 1 and 5')
    cache_dir = Path(cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    dest = cache_dir / (asset['sha256'] + '.archive')
    if dest.exists():
        if sha256(dest) != asset['sha256']:
            raise ValueError('cached archive SHA256 mismatch; remove corrupt cache and retry')
        return dest
    request = urllib.request.Request(asset['url'], headers={'User-Agent': 'HermesYF-bootstrap/1'})
    open_url = opener or urllib.request.urlopen
    for attempt in range(retries):
        partial = None
        try:
            with tempfile.NamedTemporaryFile(dir=cache_dir, prefix='.download-', delete=False) as out:
                partial = Path(out.name)
                deadline, size = time.monotonic() + 600, 0
                with open_url(request, timeout=timeout) as response:
                    while chunk := response.read(1024 * 1024):
                        size += len(chunk)
                        if size > 512 * 1024 * 1024 or time.monotonic() > deadline:
                            raise ValueError('download size/time limit exceeded')
                        out.write(chunk)
            if sha256(partial) != asset['sha256']:
                raise ValueError('download SHA256 mismatch')
            os.replace(partial, dest)
            return dest
        except (OSError, urllib.error.URLError, http.client.HTTPException) as exc:
            if attempt == retries - 1:
                raise RuntimeError('download failed after bounded retries; check HTTPS_PROXY/NO_PROXY') from exc
            sleep(min(2 ** attempt, 4))
        finally:
            if partial is not None:
                partial.unlink(missing_ok=True)


def atomic_binary(source, target):
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, prefix='.' + target.name + '-', delete=False) as out:
            temporary = Path(out.name)
            with Path(source).open('rb') as stream:
                shutil.copyfileobj(stream, out)
            out.flush()
            os.fsync(out.fileno())
        temporary.chmod(0o755)
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def install_tool(name, spec, asset, bin_dir, cache_dir, home, search_path=None, retries=3):
    existing = find_tool(name, spec['version'], bin_dir, home, search_path)
    if existing['ok']:
        target = Path(bin_dir) / name
        # Ensure the first PATH entry cannot shadow a preserved good binary.
        # Never introduce a second proxy executable or disturb a running proxy.
        if name != 'mihomo' and Path(existing['path']).absolute() != target.absolute():
            target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=target.parent, prefix='.tool-link-') as temp:
                link = Path(temp) / name
                link.symlink_to(Path(existing['path']).absolute())
                os.replace(link, target)
            existing = {**existing, 'original_path': existing['path'], 'path': str(target)}
        return {**existing, 'status': 'preserved_running' if existing['status'] == 'preserved_running' else 'preserved'}
    archive = fetch_archive(asset, cache_dir, retries=retries)
    with tempfile.TemporaryDirectory(dir=cache_dir, prefix='extract-') as temp:
        unpacked = Path(temp) / 'unpacked'
        safe_extract(archive, unpacked, asset['format'])
        source = unpacked / asset['member']
        check = probe_tool(name, source, spec['version'])
        if not check['ok']:
            raise ValueError('downloaded binary failed version/identity probe: ' + name)
        target = Path(bin_dir) / name
        if name == 'go':
            # Go needs its complete GOROOT, not a detached compiler executable.
            store = Path(home) / '.local/lib/hermesyf/go'
            store.mkdir(parents=True, exist_ok=True)
            final = store / (spec['version'] + '-' + asset['sha256'][:16])
            if final.exists():
                if sha256(final / 'bin/go') != sha256(source):
                    raise ValueError('existing Go tree does not match verified archive')
            else:
                stage = Path(tempfile.mkdtemp(dir=store, prefix='.go-'))
                try:
                    shutil.copytree(unpacked / 'go', stage / 'tree')
                    os.replace(stage / 'tree', final)
                finally:
                    shutil.rmtree(stage)
            target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=target.parent, prefix='.go-link-') as tmp:
                link = Path(tmp) / 'go'
                link.symlink_to(final / 'bin/go')
                os.replace(link, target)
        else:
            atomic_binary(source, target)
    result = probe_tool(name, target, spec['version'])
    if not result['ok']:
        raise ValueError('installed binary failed verification: ' + name)
    return {**result, 'status': 'installed', 'archive_sha256': asset['sha256']}


def template_status(destination):
    destination = Path(destination)
    count = sum(1 for p in destination.rglob('*.yaml') if p.is_file()) if destination.is_dir() else 0
    return {'ok': count > 0, 'status': 'preserved_existing' if count else 'missing',
            'path': str(destination), 'yaml_count': count}


def install_templates(spec, destination, cache_dir, retries=3):
    existing = template_status(destination)
    if existing['ok']:
        return existing
    destination = Path(destination)
    if destination.exists():
        raise ValueError('template destination exists but has no YAML; refusing to replace user directory')
    archive = fetch_archive(spec, cache_dir, retries=retries)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix='.templates-') as temp:
        safe_extract(archive, Path(temp) / 'unpacked', spec['format'])
        source = Path(temp) / 'unpacked' / spec['tree']
        status = template_status(source)
        if not status['ok']:
            raise ValueError('verified template archive contains no YAML templates')
        (source / '.hermesyf-source.json').write_text(json.dumps({'version': spec['version'], 'sha256': spec['sha256']}))
        os.replace(source, destination)
    return {**template_status(destination), 'status': 'installed', 'version': spec['version'], 'archive_sha256': spec['sha256']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true', help='read-only offline version and identity checks')
    mode.add_argument('--install', action='store_true', help='install missing/old tools; preserve valid binaries')
    parser.add_argument('--manifest', type=Path, default=Path(__file__).resolve().parents[1] / 'deploy/versions.json')
    parser.add_argument('--tools', help='comma-separated tool names; default: all manifest tools')
    parser.add_argument('--bin-dir', type=Path, help='override all tool destinations (default: scanners in ~/go/bin, others in ~/.local/bin)')
    parser.add_argument('--cache-dir', type=Path, default=Path.home() / '.cache/hermesyf/dependencies')
    parser.add_argument('--templates', action='store_true', help='also install/check pinned Nuclei templates')
    parser.add_argument('--templates-dir', type=Path, default=Path.home() / 'nuclei-templates')
    parser.add_argument('--retries', type=int, choices=range(1, 6), default=3)
    parser.add_argument('--json', action='store_true', help='machine-readable results including actual binary SHA256')
    args = parser.parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
        key = platform_key()
        names = list(dict.fromkeys(args.tools.split(','))) if args.tools else list(manifest['tools'])
        unknown = set(names) - set(manifest['tools'])
        if unknown:
            raise ValueError('unknown tools: ' + ', '.join(sorted(unknown)))
    except (ValueError, KeyError, OSError) as exc:
        parser.error(str(exc))
    results = {}
    for name in names:
        spec = manifest['tools'][name]
        bin_dir = args.bin_dir or (Path.home() / ('go/bin' if name in ('httpx', 'nuclei', 'naabu', 'subfinder') else '.local/bin'))
        try:
            if args.install:
                results[name] = install_tool(name, spec, spec['assets'][key], bin_dir,
                                             args.cache_dir, Path.home(), retries=args.retries)
            else:
                results[name] = find_tool(name, spec['version'], bin_dir, Path.home())
        except (ValueError, RuntimeError, OSError, KeyError, tarfile.TarError, zipfile.BadZipFile) as exc:
            results[name] = {'ok': False, 'status': 'failed', 'error': str(exc)}
    proxy_exists = any(p.is_file() for p in (Path.home() / '.config/mihomo/config.yaml',
                                           Path.home() / '.config/clash/config.yaml'))
    report = {'ok': all(r['ok'] for r in results.values()), 'platform': key, 'tools': results,
              'configuration': {'proxy': {'status': 'existing_not_modified' if proxy_exists else 'pending_user_configuration'},
                                'model': {'status': 'not_managed'}},
              'path_hint': (str(args.bin_dir) if args.bin_dir else
                            str(Path.home() / 'go/bin') + os.pathsep + str(Path.home() / '.local/bin')),
              'note': 'No services started. No proxy subscriptions, model keys, or target-network policy configured.'}
    if args.templates:
        try:
            report['templates'] = (install_templates(manifest['templates'], args.templates_dir, args.cache_dir, args.retries)
                                   if args.install else template_status(args.templates_dir))
        except (ValueError, RuntimeError, OSError, KeyError, tarfile.TarError) as exc:
            report['templates'] = {'ok': False, 'status': 'failed', 'error': str(exc)}
        report['ok'] = report['ok'] and report['templates']['ok']
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for name, result in results.items():
            print(f"{name}: {result['status']} {result.get('version') or ''} {result.get('path') or ''}")
            if result.get('error'):
                print('  ' + result['error'])
        if args.templates:
            print('Templates: ' + report['templates']['status'])
            if report['templates'].get('error'):
                print('  ' + report['templates']['error'])
        print('Proxy configuration: ' + report['configuration']['proxy']['status'])
        print('PATH: ' + report['path_hint'])
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
