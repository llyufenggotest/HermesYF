"""A bounded target-to-evidence assessment with durable, explicit completion.

This controller automates the supported baseline checks. Unsupported classes and
missing authenticated coverage stay visible; template candidates never become
confirmed vulnerabilities by virtue of a successful command.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import socket
import sys
import uuid
from urllib.parse import urlsplit, urlunsplit
from yf_tools import task_contract as tc
from yf_tools.assessment_plan import target_host, PlanError
from yf_tools.assessment_run import run, _payload_digest
from yf_tools.report_artifact import save as publish


class WorkflowError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).isoformat()


def normalize_target(target):
    if not isinstance(target, str) or target != target.strip() or not target:
        raise WorkflowError('a target URL or hostname is required')
    if '://' not in target:
        target = 'https://' + target
    try:
        u = urlsplit(target)
        if u.scheme not in ('http', 'https') or not u.hostname or u.username is not None or u.password is not None or u.query or u.fragment:
            raise WorkflowError('HTTP(S) target without credentials/query/fragment required')
        host = target_host(target)
        port = u.port or (443 if u.scheme == 'https' else 80)
        if not 1 <= port <= 65535:
            raise WorkflowError('invalid port')
    except ValueError as exc:
        raise WorkflowError(str(exc)) from exc
    netloc = '[' + host + ']' if ':' in host else host
    if u.port is not None:
        netloc += ':' + str(port)
    return urlunsplit((u.scheme, netloc, u.path or '/', '', ''))


@contextmanager
def _lock(directory):
    fd = os.open(directory / '.workflow.lock', os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise WorkflowError('another process owns this workflow') from exc
        yield
    finally:
        os.close(fd)


def make_policy(target, proxy, templates=None, template_dir=None, duration=300):
    u = urlsplit(target)
    host = target_host(target)
    port = u.port or (443 if u.scheme == 'https' else 80)
    now = datetime.now(timezone.utc)
    p = {'targets': [host], 'exclude': [], 'allowed_tests': ['http_baseline', 'port_scan'],
         'http_ports': [port], 'http_paths': [u.path or '/'], 'port_scan_ports': [port],
         'requests_per_second': 2, 'max_targets': 1,
         'window_start': (now - timedelta(seconds=1)).isoformat(),
         'window_end': (now + timedelta(seconds=duration)).isoformat(),
         'egress': proxy, 'scan_timeout_seconds': min(duration, 120)}
    try:
        address = ipaddress.ip_address(host)
        if address.is_loopback:
            p['allow_direct_loopback'] = True
    except ValueError:
        # This is address inventory, not proof of network egress. The transport
        # rechecks the address set and enforces its own proxy before connecting.
        records = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        p['dns_addresses'] = {host: sorted({r[4][0] for r in records})}
    if templates is None and (u.path or '/') == '/':
        template_dir = str(Path(__file__).resolve().parent / 'templates')
        templates = ['directory-index.json', 'debug-trace.json']
    if templates:
        if not template_dir:
            raise WorkflowError('template_dir required with templates')
        root = Path(template_dir).resolve(strict=True)
        hashes = {}
        for name in templates:
            candidate = root / name
            if Path(name).is_absolute() or '..' in Path(name).parts or candidate.is_symlink():
                raise WorkflowError('contained regular template path required')
            candidate.resolve(strict=True).relative_to(root)
            if not candidate.is_file() or candidate.stat().st_size > 65536:
                raise WorkflowError('bounded regular template required')
            hashes[name] = hashlib.sha256(candidate.read_bytes()).hexdigest()
        p.update(allowed_tests=p['allowed_tests'] + ['template_scan'],
                 nuclei_templates=list(templates), approved_template_dir=str(root),
                 nuclei_template_hashes=hashes)
    return p


def _verify_delivered(state, directory):
    """Check the sealed bytes and semantic links without executing a scanner."""
    report_path = directory / 'report.json'
    contract_path = directory / 'contract.json'
    if state.get('report_path') != str(report_path) or not report_path.is_file():
        raise WorkflowError('delivered report missing or path changed')
    if tc._sha256(report_path) != state.get('report_sha256'):
        raise WorkflowError('delivered report hash changed')
    if not contract_path.is_file() or tc._sha256(contract_path) != state.get('contract_sha256'):
        raise WorkflowError('delivered sealed contract hash changed or missing')
    c = tc.load(contract_path)
    if c.get('state') != 'delivered' or c.get('snapshot_sha256') != tc._snapshot_hash(c):
        raise WorkflowError('delivered contract snapshot mismatch')
    p = json.loads((directory / 'policy.json').read_text())
    targets = json.loads((directory / 'targets.json').read_text())
    report = json.loads(report_path.read_text())
    target = state['target']
    plan = (c.get('coverage') or {}).get('planned_items') or []
    bindings = {'policy_sha256': _payload_digest(p), 'targets_sha256': _payload_digest(targets),
                'planned_items_sha256': _payload_digest(plan)}
    if (targets != [target] or c.get('target') != target
            or c.get('scope') != p.get('targets') or c.get('forbidden') != (p.get('exclude') or [])
            or c.get('egress') != p.get('egress')
            or c.get('egress_socks5') != p.get('egress_socks5')
            or c.get('deliverables') != [str(report_path)]
            or report.get('kind') != 'yf_workflow_report' or report.get('target') != target
            or any(state.get(k) != v or report.get(k) != v for k, v in bindings.items())):
        raise WorkflowError('delivered target/policy/report binding mismatch')
    chosen = list(p.get('allowed_tests') or [])
    if ({(it.get('target'), it.get('task_type')) for it in plan}
            != {(target, task) for task in chosen}):
        raise WorkflowError('delivered plan target/task binding mismatch')
    assessment = report.get('assessment') or {}
    # Older injected executors have no runner binding. When present, the full
    # runner binding is checked; the workflow's own binding is always required.
    effective = dict(p)
    effective['egress'] = str(c['egress']).strip()
    effective['_contract_forbidden'] = list(c.get('forbidden') or [])
    if c.get('egress_socks5'):
        effective['egress_socks5'] = c['egress_socks5']
    if 'policy_sha256' in assessment and (
            assessment.get('input_policy_sha256', assessment.get('policy_sha256')) != bindings['policy_sha256']
            or assessment.get('policy_sha256') != _payload_digest(effective)
            or assessment.get('targets_sha256') != bindings['targets_sha256']
            or assessment.get('targets') != targets or assessment.get('selected_tasks') != chosen):
        raise WorkflowError('delivered assessment binding mismatch')
    problems = tc.verify(c)
    if problems:
        raise WorkflowError('delivered contract verification failed: ' + '; '.join(problems))


def _partial_manifest(state, directory):
    """Inventory surviving bytes independently of a failing contract write."""
    c = {}
    errors = []
    try:
        c = tc.load(directory / 'contract.json')
    except (OSError, ValueError) as exc:
        errors.append(f'contract read: {type(exc).__name__}: {exc}')
    registered = {(str(Path(e['path']).resolve()), e.get('sha256'))
                  for e in c.get('evidence', [])}
    artifacts, orphans = [], []
    for path in sorted(directory.rglob('*')):
        if path.is_symlink() or not path.is_file() or path.name in (
                '.workflow.lock', 'workflow.json', 'contract.json') or path.name.endswith('.lock'):
            continue
        if path.name.startswith('partial-manifest-'):
            continue
        try:
            item = {'path': str(path), 'sha256': tc._sha256(path), 'bytes': path.stat().st_size}
        except OSError as exc:
            errors.append(f'artifact read {path}: {exc}')
            continue
        item['registered'] = (str(path.resolve()), item['sha256']) in registered
        artifacts.append(item)
        if not item['registered']:
            orphans.append(item)
    manifest = {'kind': 'yf_workflow_partial_manifest', 'target': state['target'],
                'state': state['state'], 'error': state.get('error'), 'created_at': _now(),
                'attempts': state.get('attempts', []), 'policy_sha256': state.get('policy_sha256'),
                'coverage': c.get('coverage') or {}, 'contract_state': c.get('state'),
                'registered_evidence': c.get('evidence') or [], 'artifacts': artifacts,
                'orphan_artifacts': orphans, 'inventory_errors': errors, 'retry_safe': False,
                'reconciliation': 'preserve artifacts; reconcile registration before any new attempt'}
    state['orphan_artifacts'] = orphans
    path = directory / ('partial-manifest-' + uuid.uuid4().hex + '.json')
    try:
        artifact = publish(path, manifest)
        state.update(partial_manifest_path=str(path), partial_manifest_sha256=artifact['sha256'])
    except (OSError, ValueError) as exc:
        # The inline copy remains consumable if immutable publication failed.
        state.update(partial_manifest=manifest, partial_manifest_error=f'{type(exc).__name__}: {exc}')


def _verify_existing(state, directory):
    """Resume is read/verify by default; it never blindly repeats an unknown run."""
    if state.get('state') in ('preparing', 'running'):
        state.update(state='unknown', error='previous owner ended during preparation/execution; reconcile evidence before retry', updated_at=_now())
        _partial_manifest(state, directory)
        tc._atomic_write(directory / 'workflow.json', state)
        return state
    if state.get('state') == 'delivered':
        _verify_delivered(state, directory)
    return state


def assess(target, output_dir, *, proxy='http://127.0.0.1:7890', templates=None,
           template_dir=None, duration=300, resume=False, policy=None):
    target = normalize_target(target)
    requested_directory = Path(output_dir).absolute()
    if any(part.is_symlink() for part in (requested_directory, *requested_directory.parents)):
        raise WorkflowError('symlink output directory not supported')
    directory = requested_directory.resolve()
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    if not directory.is_dir() or directory.is_symlink():
        raise WorkflowError('trusted directory required')
    if type(duration) is not int or not 1 <= duration <= 3600:
        raise WorkflowError('duration must be 1..3600 seconds')
    with _lock(directory):
        state_path = directory / 'workflow.json'
        if state_path.exists():
            if not resume:
                raise WorkflowError('workflow exists; use --resume or a new output directory')
            state = json.loads(state_path.read_text())
            if state.get('kind') != 'yf_workflow' or state.get('target') != target:
                raise WorkflowError('resume target/state mismatch')
            return _verify_existing(state, directory)
        if resume:
            raise WorkflowError('no workflow to resume')
        if any(p.name != '.workflow.lock' for p in directory.iterdir()):
            raise WorkflowError('initialization requires an empty output directory (except .workflow.lock)')
        state = {'kind': 'yf_workflow', 'version': 1, 'target': target,
                 'state': 'preparing', 'started_at': _now(), 'attempts': [],
                 'not_tested': {'template_scan': 'no reviewed templates selected',
                     'subdomain_enumeration': 'exact-target workflow; no subdomain discovery executed',
                     'unlisted_ports': 'only policy-declared ports tested',
                     'unlisted_paths': 'only policy-declared HTTP paths tested',
                     'authenticated_testing': 'no role/account fixtures provided',
                     'business_logic': 'no executable business assertions provided'},
                 'limitations': ['Only declared baseline checks automated',
                     'No authenticated/multi-role/business-logic coverage without additional fixtures',
                     'Template matches are candidates, not independently verified vulnerabilities']}
        tc._atomic_write(state_path, state)
        contract_path = directory / 'contract.json'
        try:
            p = dict(policy) if policy is not None else make_policy(target, proxy, templates, template_dir, duration)
            from yf_tools.scope import target_allowed
            if not target_allowed(target, p.get('targets') or []):
                raise WorkflowError('input target not in supplied policy')
            # The workflow budget narrows an explicit policy, never extends it.
            now = datetime.now(timezone.utc)
            try:
                end = datetime.fromisoformat(p['window_end'])
                start = datetime.fromisoformat(p['window_start'])
                if start.tzinfo is None or end.tzinfo is None:
                    raise ValueError('naive policy window')
                end = min(end, datetime.fromisoformat(state['started_at']) + timedelta(seconds=duration))
                remaining = (end - now).total_seconds()
                timeout = p.get('scan_timeout_seconds', remaining)
                if (not start <= now < end or isinstance(timeout, bool)
                        or not isinstance(timeout, (int, float))
                        or not math.isfinite(timeout) or timeout <= 0):
                    raise ValueError('inactive window or invalid timeout')
            except (KeyError, TypeError, ValueError) as exc:
                raise WorkflowError('active aware policy window and positive timeout required') from exc
            p['window_end'] = end.isoformat()
            p['scan_timeout_seconds'] = min(timeout, remaining, duration)
            p['egress'] = p.get('egress') or proxy
            chosen = list(p.get('allowed_tests') or [])
            if 'template_scan' in chosen:
                state['not_tested'].pop('template_scan', None)
            state['policy_sha256'] = _payload_digest(p)
            publish(directory / 'policy.json', p)
            publish(directory / 'targets.json', [target])
            u = urlsplit(target)
            host = target_host(target)
            try:
                addresses = [str(ipaddress.ip_address(host))]
            except ValueError:
                addresses = list((p.get('dns_addresses') or {}).get(host) or [])
            inventory_path = directory / 'inventory.json'
            inventory = {'kind': 'target_inventory', 'target': target, 'host': host,
                         'port': u.port or (443 if u.scheme == 'https' else 80),
                         'scheme': u.scheme, 'path': u.path or '/', 'addresses': addresses,
                         'discovery_scope': 'exact_target', 'created_at': _now(),
                         'not_tested': ['subdomain_enumeration', 'unlisted_ports', 'unlisted_paths']}
            publish(inventory_path, inventory)
            state['inventory_path'] = str(inventory_path)
            c = tc.new(target, operation='low_impact', task='bounded target-driven assessment')
            c.update(scope=list(p['targets']), forbidden=list(p.get('exclude') or []),
                     egress=p.get('egress') or proxy)
            tc.set_state(c, 'ready');tc.set_state(c, 'running')
            for evidence_path in (directory / 'policy.json', directory / 'targets.json', inventory_path):
                tc.add_evidence(c, str(evidence_path), kind='artifact', note='workflow input/inventory')
            tc.save(contract_path, c)
            state.update(state='running', updated_at=_now())
            state['attempts'].append({'id': uuid.uuid4().hex, 'started_at': _now()})
            tc._atomic_write(state_path, state)
            result = run(p, [target], tasks=chosen, contract=contract_path)
            c = tc.load(contract_path)
            state['targets_sha256'] = _payload_digest([target])
            state['planned_items_sha256'] = _payload_digest((c.get('coverage') or {}).get('planned_items') or [])
            report = {'kind': 'yf_workflow_report', 'target': target, 'assessment': result,
                      'policy_sha256': state['policy_sha256'], 'targets_sha256': state['targets_sha256'],
                      'planned_items_sha256': state['planned_items_sha256'],
                      'not_tested': state['not_tested'],
                      'limitations': state['limitations'], 'vulnerability_verified': False,
                      'created_at': _now()}
            report_path = directory / 'report.json'
            artifact = publish(report_path, report)
            state.update(report_path=str(report_path), report_sha256=artifact['sha256'])
            c = tc.load(contract_path)
            tc.add_evidence(c, str(report_path), kind='artifact', note='bounded workflow report')
            c['deliverables'] = [str(report_path)]
            if result.get('status') == 'completed' and result.get('coverage_complete'):
                try:
                    tc.set_state(c, 'verify')
                except tc.ContractError:
                    pass
                tc.close(c)
            else:
                c['state'] = 'blocked'
            tc.save(contract_path, c)
            state.update(state=c['state'], report_path=str(report_path),
                         contract_sha256=tc._sha256(contract_path),
                         report_sha256=artifact['sha256'], updated_at=_now(),
                         unmet=list(c.get('unmet') or []), result_status=result.get('status'))
            if state['state'] == 'delivered':
                _verify_delivered(state, directory)
            tc._atomic_write(state_path, state)
            return state
        except Exception as exc:
            state.update(state='blocked', error=f'{type(exc).__name__}: {exc}', updated_at=_now())
            _partial_manifest(state, directory)
            tc._atomic_write(state_path, state)
            return state


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--target', required=True)
    ap.add_argument('--output-dir', required=True)
    ap.add_argument('--proxy', default='http://127.0.0.1:7890')
    ap.add_argument('--template-dir')
    ap.add_argument('--template', action='append', default=None)
    ap.add_argument('--no-templates', action='store_true', help='explicitly omit default reviewed template checks')
    ap.add_argument('--duration', type=int, default=300)
    ap.add_argument('--policy', help='optional explicit policy JSON; default derives bounded baseline checks')
    ap.add_argument('--resume', action='store_true')
    args = ap.parse_args(argv)
    try:
        p = json.loads(Path(args.policy).read_text()) if args.policy else None
        result = assess(args.target, args.output_dir, proxy=args.proxy,
                        templates=[] if args.no_templates else args.template, template_dir=args.template_dir,
                        duration=args.duration, resume=args.resume, policy=p)
    except (OSError, ValueError) as exc:
        print(f'workflow: {exc}', file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result['state'] == 'delivered' else 2


if __name__ == '__main__':
    sys.exit(main())
