"""Deadline and bounded subprocess capture shared by scanner wrappers.

Captured bytes stay internal; reports expose counters and structured sanitized
fields, never scanner stderr or request/response bodies.
"""
from datetime import datetime, timezone
import math
import os
import selectors
import signal
import subprocess
import time
from urllib.parse import urlsplit, urlunsplit

from yf_tools.assessment_plan import PlanError


def execution_deadline(policy, *, max_seconds=300, deadline_monotonic=None):
    now = time.monotonic()
    duration = policy.get('scan_timeout_seconds', max_seconds)
    if isinstance(duration, bool) or not isinstance(duration, (float, int)) or not math.isfinite(duration) or duration <= 0:
        raise PlanError('scan_timeout_seconds must be finite and positive')
    end = now + min(duration, max_seconds)
    if deadline_monotonic is not None:
        if isinstance(deadline_monotonic, bool) or not isinstance(deadline_monotonic, (float, int)) or not math.isfinite(deadline_monotonic):
            raise PlanError('invalid monotonic deadline')
        end = min(end, deadline_monotonic)
    if 'window_start' in policy or 'window_end' in policy:
        for key in ('window_start', 'window_end'):
            if key not in policy:
                continue
            try:
                value = datetime.fromisoformat(policy[key])
                if value.tzinfo is None:
                    raise ValueError
            except (TypeError, ValueError) as exc:
                raise PlanError('window timestamps require timezone') from exc
            delta = (value - datetime.now(timezone.utc)).total_seconds()
            if key == 'window_end':
                end = min(end, now + delta)
            elif delta > 0:
                raise PlanError('execution window not started')
    return end


def remaining(deadline_monotonic):
    value = deadline_monotonic - time.monotonic()
    if value <= 0:
        raise TimeoutError('execution deadline expired')
    return value


def sanitize_url(value):
    """Display URL only: no userinfo, query, fragment, controls, or arbitrary text."""
    if not isinstance(value, str) or len(value) > 8192 or any(ord(c) < 32 for c in value):
        return '[redacted]'
    try:
        url = urlsplit(value)
        if url.scheme not in ('http', 'https') or not url.hostname:
            return '[redacted]'
        host = url.hostname
        if ':' in host:
            host = '[' + host + ']'
        if url.port:
            host += ':' + str(url.port)
        return urlunsplit((url.scheme, host, url.path or '/', '', ''))
    except ValueError:
        return '[redacted]'


def run_bounded(argv, *, deadline_monotonic, max_stdout_bytes=1048576,
                max_stderr_bytes=16384, env=None, cwd=None):
    """Drain both pipes incrementally, retain a bounded prefix, kill process group.

    Deadline includes descendants holding pipes after the direct child exits.
    Overflow is explicit and wrappers never claim completed with truncated output.
    """
    for value in (max_stdout_bytes, max_stderr_bytes):
        if type(value) is not int or value <= 0:
            raise PlanError('capture limits must be positive integers')
    result = {'stdout': b'', 'stderr': b'', 'stdout_bytes': 0, 'stderr_bytes': 0,
              'stdout_truncated': False, 'stderr_truncated': False,
              'timed_out': False, 'returncode': None}
    if deadline_monotonic <= time.monotonic():
        result['timed_out'] = True
        return result
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            stdin=subprocess.DEVNULL, shell=False, start_new_session=True,
                            env=env, cwd=cwd)
    buffers = {'stdout': bytearray(), 'stderr': bytearray()}
    caps = {'stdout': max_stdout_bytes, 'stderr': max_stderr_bytes}
    selector = selectors.DefaultSelector()
    for name in buffers:
        pipe = getattr(proc, name)
        os.set_blocking(pipe.fileno(), False)
        selector.register(pipe, selectors.EVENT_READ, name)
    try:
        while selector.get_map():
            left = deadline_monotonic - time.monotonic()
            if left <= 0:
                result['timed_out'] = True
                break
            for key, _ in selector.select(min(left, 0.05)):
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                name = key.data
                result[name + '_bytes'] += len(chunk)
                space = caps[name] - len(buffers[name])
                buffers[name].extend(chunk[:space])
                if len(chunk) > space:
                    result[name + '_truncated'] = True
        if proc.poll() is None:
            if time.monotonic() >= deadline_monotonic:
                result['timed_out'] = True
            else:
                try:
                    proc.wait(timeout=remaining(deadline_monotonic))
                except (TimeoutError, subprocess.TimeoutExpired):
                    result['timed_out'] = True
    finally:
        # Reap children as well as a parent that exited while pipes stayed open.
        if result['timed_out'] or proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        proc.wait()
        selector.close()
        proc.stdout.close()
        proc.stderr.close()
    result.update({name: bytes(value) for name, value in buffers.items()})
    result['returncode'] = proc.returncode
    return result


def capture_metadata(capture):
    return {key: value for key, value in capture.items() if key not in ('stdout', 'stderr')}
