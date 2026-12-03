"""Task contract: the structured form of "what this run is allowed to do, and what counts as done".

Why this exists
---------------
A prompt that says "targets come from 风哥" is advice; it does not stop a scanner. This module
turns that advice into a file the executors read, and a completion check that fails when the
evidence does not back the claim.

Design
------
* One JSON document per task, plain stdlib, atomic writes, no daemons.
* State machine: draft -> ready -> running -> verify -> delivered, plus blocked/failed/stopped.
* Evidence entries carry path + sha256 + timestamp, so a later reader can prove the bytes are
  the ones that were produced (a pointer alone rots).
* Findings are tri-state: observed / candidate / confirmed (explicit human review claim).
  Attestation schema/hash checks are not automatic technical reproduction or identity proof.
* close() refuses to deliver when evidence is missing, a hash no longer matches, or a promised
  deliverable was never produced — "the workflow ran" is not "the task is done".

CLI
---
    python3 -m yf_tools.task_contract new    --target T --operation active -o c.json
    python3 -m yf_tools.task_contract set    c.json --scope a.example --egress 127.0.0.1:7890
    python3 -m yf_tools.task_contract state  c.json ready
    python3 -m yf_tools.task_contract evidence c.json --path /root/apks/x.yml --kind sub
    python3 -m yf_tools.task_contract finding  c.json --id F1 --status candidate --note "..."
    python3 -m yf_tools.task_contract coverage c.json --planned 100 --done 74
    python3 -m yf_tools.task_contract verify c.json
    python3 -m yf_tools.task_contract close  c.json
"""
from __future__ import annotations

import argparse
import copy
import fcntl
import hashlib
import json
import os
import stat
import sys
import tempfile
from datetime import datetime, timezone
from contextlib import contextmanager
from pathlib import Path

OPERATIONS = ("read_only", "low_impact", "active", "validation")
STATES = ("draft", "ready", "running", "verify", "delivered", "blocked", "failed", "stopped")
FINDING_STATES = ("observed", "candidate", "confirmed")

# Allowed transitions. blocked/failed/stopped are reachable from any live state.
_TRANSITIONS = {
    "draft": {"ready", "blocked", "failed", "stopped"},
    "ready": {"running", "blocked", "failed", "stopped"},
    "running": {"verify", "blocked", "failed", "stopped"},
    "verify": {"delivered", "running", "blocked", "failed", "stopped"},
    "delivered": set(),
    "blocked": {"ready", "stopped"},
    "failed": {"ready", "stopped"},
    "stopped": set(),
}


class ContractError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_write(path: Path, data: dict, exclusive: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        if exclusive:
            try:
                os.link(tmp, path)
            except FileExistsError as exc:
                raise ContractError(f"contract already exists: {path}") from exc
        else:
            os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _contract_path(path: str | Path) -> Path:
    """Canonicalize lexical aliases, rejecting symlinks before resolving them."""
    raw = Path(path).expanduser().absolute()
    cursor = Path(raw.anchor)
    for component in raw.parts[1:]:
        cursor = cursor / component
        if cursor.is_symlink():
            raise ContractError(f"contract path contains symlink: {cursor}")
    return raw.resolve()


@contextmanager
def transaction(path: str | Path, *, initial: dict | None = None):
    """Hold a per-canonical-path advisory flock across load, edit and atomic save.

    Successful exit saves changes; exceptions leave the document unchanged. Pass
    initial=new(...) only for exclusive creation. The stable .lock sidecar is
    never unlinked: locking the replaced JSON inode would lose serialization.
    All cooperating writers must use this API, not separate load()/save() calls.
    """
    p = _contract_path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    lock = p.with_name(p.name + ".lock")
    try:
        fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        raise ContractError(f"cannot open contract lock: {lock}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ContractError(f"contract lock is not a regular file: {lock}")
        fcntl.flock(fd, fcntl.LOCK_EX)
        # Recheck after waiting; another writer may have changed the path.
        if _contract_path(path) != p:
            raise ContractError("contract path changed while acquiring lock")
        if initial is not None:
            if p.exists():
                raise ContractError(f"contract already exists: {p}")
            data = copy.deepcopy(initial)
        else:
            data = load(p)
        before = copy.deepcopy(data)
        yield data
        if initial is not None:
            data["updated_at"] = _now()
            _atomic_write(p, data, exclusive=True)
        elif data != before:
            save(p, data)
    finally:
        os.close(fd)


def create(path: str | Path, data: dict) -> None:
    """Publish an initial contract without replacing any existing document."""
    with transaction(path, initial=data):
        pass


def load(path: str | Path) -> dict:
    p = _contract_path(path)
    if not p.is_file():
        raise ContractError(f"contract not found: {p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ContractError(f"contract is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("kind") != "yf_task_contract":
        raise ContractError("not a yf_task_contract document")
    return data


def save(path: str | Path, data: dict) -> None:
    """Low-level atomic save; use transaction() for read-modify-write isolation."""
    data["updated_at"] = _now()
    _atomic_write(_contract_path(path), data)


def new(target: str, operation: str = "active", task: str = "") -> dict:
    if not isinstance(target, str) or not target.strip():
        raise ContractError("target is required")
    if operation not in OPERATIONS:
        raise ContractError(f"operation must be one of {OPERATIONS}")
    return {
        "kind": "yf_task_contract",
        "version": 1,
        "task": task or target,
        "target": target.strip(),
        "operation": operation,
        "state": "draft",
        "scope": [],
        "forbidden": [],
        "egress": "",
        "deliverables": [],
        "evidence": [],
        "findings": [],
        "coverage": {"planned": 0, "done": 0, "skipped": []},
        "unmet": [],
        "history": [{"at": _now(), "event": "created", "target": target, "operation": operation}],
        "created_at": _now(),
        "updated_at": _now(),
    }


def set_state(data: dict, new_state: str, force: bool = False) -> dict:
    if new_state not in STATES:
        raise ContractError(f"state must be one of {STATES}")
    if data.get("state") == "delivered" and new_state != "delivered" and not force:
        raise ContractError("delivered 不能直接回退；要改先 reopen")
    cur = data.get("state", "draft")
    if new_state == cur:
        return data
    if new_state not in _TRANSITIONS.get(cur, set()):
        raise ContractError(f"illegal transition {cur} -> {new_state}")
    if new_state == "ready":
        if not data.get("target"):
            raise ContractError("cannot ready a contract without a target")
        if not data.get("scope"):
            raise ContractError("cannot ready a contract without an explicit scope list")
    if new_state == "verify" and cur == "running":
        done = int((data.get("coverage") or {}).get("done") or 0)
        if done <= 0:
            raise ContractError("done=0：没有任何已完成的计划项，不能进 verify")
    data["state"] = new_state
    data.setdefault("history", []).append({"at": _now(), "event": "state", "from": cur, "to": new_state})
    return data


_SNAPSHOT_FIELDS = ("target", "operation", "task", "scope", "forbidden", "egress", "egress_socks5",
                    "deliverables", "evidence", "findings", "coverage")


def _snapshot_fields(data: dict) -> dict:
    return copy.deepcopy({k: data.get(k) for k in _SNAPSHOT_FIELDS})


def _snapshot_hash(data: dict) -> str:
    blob = json.dumps(_snapshot_fields(data), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


def _verify_snapshots(data: dict) -> list[str]:
    problems = []
    if data.get("state") == "delivered":
        if data.get("snapshot_sha256") != _snapshot_hash(data):
            problems.append("delivered snapshot_sha256 mismatch or missing")
    snapshots = data.get("delivered_snapshots", [])
    if not isinstance(snapshots, list):
        return problems + ["delivered_snapshots is not a list"]
    for index, snapshot in enumerate(snapshots):
        if not isinstance(snapshot, dict) or not isinstance(snapshot.get("content"), dict):
            problems.append(f"delivered snapshot[{index}] invalid content")
        elif snapshot.get("sha256") != _snapshot_hash(snapshot["content"]):
            problems.append(f"delivered snapshot[{index}] hash mismatch")
    return problems


def reopen(data: dict, reason: str = "") -> dict:
    """把已交付的契约拉回 running 做补充。

    交付时的证据/发现/覆盖度会原样封存进 delivered_snapshots，带哈希；
    reopen 后可以改当前内容，但改不动已封存的那一份。
    """
    if data.get("state") != "delivered":
        raise ContractError(f"只有 delivered 才能 reopen（当前 {data.get('state')}）")
    problems = _verify_snapshots(data)
    if problems:
        raise ContractError("; ".join(problems))
    snap = {
        "at": data.get("delivered_at") or _now(),
        "sha256": data.get("snapshot_sha256") or _snapshot_hash(data),
        "reason": reason,
        "content": _snapshot_fields(data),
    }
    data.setdefault("delivered_snapshots", []).append(snap)
    data["state"] = "running"
    data.pop("snapshot_sha256", None)
    data.setdefault("history", []).append(
        {"at": _now(), "event": "reopen", "from": "delivered",
         "reason": reason, "sealed_sha256": snap["sha256"]})
    return data


def _assert_mutable(data: dict) -> None:
    """已交付的契约只读：否则交付记录可以被事后改写，审计属性就没了。"""
    if data.get("state") == "delivered":
        raise ContractError("契约已 delivered，只读；要改先 task_contract reopen")


def add_evidence(data: dict, path: str, kind: str = "artifact", note: str = "") -> dict:
    _assert_mutable(data)
    p = Path(path)
    if not p.is_file():
        raise ContractError(f"evidence file does not exist: {p}")
    entry = {
        "id": f"E{len(data.get('evidence') or []) + 1}",
        "path": str(p.resolve()),
        "sha256": _sha256(p),
        "bytes": p.stat().st_size,
        "kind": kind,
        "note": note,
        "at": _now(),
    }
    ev = data.setdefault("evidence", [])
    for existing in ev:
        if existing.get("path") == entry["path"] and existing.get("sha256") == entry["sha256"]:
            return data  # same bytes already registered
    ev.append(entry)
    return data


def add_finding(data: dict, fid: str, status: str, note: str = "", target: str = "",
                evidence_ids: list | None = None) -> dict:
    """登记发现。confirmed 必须绑定具体的 evidence id，不能只是「有任意证据」。

    只检查「存在某类证据」时，拿一个无关的 hosts.txt 就能把 finding 标成已复现。
    """
    _assert_mutable(data)
    if status not in FINDING_STATES:
        raise ContractError(f"finding status must be one of {FINDING_STATES}")
    ids = [str(x) for x in (evidence_ids or [])]
    if status == "confirmed":
        if not ids:
            raise ContractError(
                "confirmed finding 必须用 --evidence 绑定证据 ID（先 task_contract evidence 登记，再看返回的 id）")
        known = {e.get("id") for e in data.get("evidence") or []}
        missing = [i for i in ids if i not in known]
        if missing:
            raise ContractError(f"evidence id 不存在: {missing}（已登记: {sorted(known)}）")
    findings = data.setdefault("findings", [])
    for item in findings:
        if item.get("id") == fid:
            item.update({"status": status, "note": note, "at": _now()})
            if ids:
                item["evidence_ids"] = ids
            if target:
                item["target"] = target
            return data
    findings.append({"id": fid, "status": status, "note": note,
                     "target": target or data.get("target", ""),
                     "evidence_ids": ids, "at": _now()})
    return data


def _attestation_problems(item: dict, evidence: dict) -> list[str]:
    """Check a human claim's schema/bindings, not its technical truth or identity."""
    record = item.get("verification")
    prefix = f"finding {item.get('id')} verification/manual attestation"
    if not isinstance(record, dict):
        return [prefix + " missing"]
    if not (record.get("version") == 1 and record.get("method") == "manual_attestation"
            and record.get("outcome") == "human_reviewed"
            and record.get("automatic_verification") is False
            and record.get("identity_authenticated") is False
            and record.get("finding_id") == item.get("id")
            and record.get("target") == item.get("target")):
        return [prefix + " invalid schema/binding (not automatic reproduction)"]
    for field in ("reviewer", "source", "statement", "at"):
        if not isinstance(record.get(field), str) or not record[field].strip():
            return [prefix + f" missing {field}"]
    try:
        if datetime.fromisoformat(record["at"]).utcoffset() is None:
            raise ValueError("timestamp needs timezone")
    except ValueError:
        return [prefix + " invalid timestamp"]
    positive = record.get("reproduction_evidence_id")
    negative = record.get("negative_control_evidence_id")
    ids = item.get("evidence_ids") or []
    if not (isinstance(positive, str) and isinstance(negative, str)
            and positive in ids and negative not in ids
            and positive in evidence and negative in evidence):
        return [prefix + " requires separate positive and negative evidence ids"]
    hashes = record.get("evidence_sha256")
    if not isinstance(hashes, dict) or set(hashes) != set(ids) | {negative}:
        return [prefix + " evidence hash bindings missing"]
    problems = []
    for ident, digest in hashes.items():
        ev = evidence.get(ident)
        if (not isinstance(digest, str) or len(digest) != 64
                or any(c not in "0123456789abcdef" for c in digest)
                or not ev or digest != ev.get("sha256")):
            problems.append(prefix + f" evidence hash mismatch: {ident}")
            continue
        try:
            if _sha256(Path(ev.get("path", ""))) != digest:
                problems.append(prefix + f" evidence bytes changed: {ident}")
        except (OSError, ValueError, TypeError):
            problems.append(prefix + f" evidence unreadable: {ident}")
    if evidence[positive].get("sha256") == evidence[negative].get("sha256"):
        problems.append(prefix + " positive/negative evidence have identical bytes")
    return problems


def attest_finding(data: dict, fid: str, *, reviewer: str, source: str, statement: str,
                   reproduction_evidence_id: str, negative_control_evidence_id: str) -> dict:
    """Record an attributed manual review, without changing finding status.

    Reviewer/source are operator declarations, not authenticated identities. This
    validates evidence hashes and schema only; it does not execute a technical
    verifier or establish that the claimed vulnerability actually reproduced.
    """
    _assert_mutable(data)
    item = next((item for item in data.get("findings", []) if item.get("id") == fid), None)
    if item is None:
        raise ContractError(f"finding not found: {fid}")
    record = {
        "version": 1, "method": "manual_attestation", "outcome": "human_reviewed",
        "automatic_verification": False, "identity_authenticated": False,
        "reviewer": reviewer, "source": source, "statement": statement, "at": _now(),
        "finding_id": fid, "target": item.get("target"),
        "reproduction_evidence_id": reproduction_evidence_id,
        "negative_control_evidence_id": negative_control_evidence_id,
    }
    evidence = {entry.get("id"): entry for entry in data.get("evidence", [])}
    ids = set(item.get("evidence_ids") or []) | {negative_control_evidence_id}
    record["evidence_sha256"] = {ident: evidence.get(ident, {}).get("sha256") for ident in ids}
    proposed = dict(item, verification=record)
    problems = _attestation_problems(proposed, evidence)
    if problems:
        raise ContractError("; ".join(problems))
    item["verification"] = record
    data.setdefault("history", []).append({"at": _now(), "event": "manual_attestation",
                                           "finding_id": fid, "reviewer": reviewer, "source": source})
    return data


def _plan_ids(cov: dict) -> list[str]:
    items = cov.get("planned_items")
    if not isinstance(items, list) or not items:
        raise ContractError("coverage.planned_items needs explicit plan ids")
    ids = [item.get("id") if isinstance(item, dict) else None for item in items]
    if any(not isinstance(ident, str) or not ident.strip() for ident in ids):
        raise ContractError("planned_items ids must be nonempty strings")
    if len(set(ids)) != len(ids) or len(ids) != cov.get("planned"):
        raise ContractError("planned_items do not match planned count/unique ids")
    return [str(ident) for ident in ids]


def _assert_plan_member(cov: dict, task_id: str) -> None:
    # Legacy callers may still build a numeric plan; verify refuses it at delivery.
    if "planned_items" in cov and task_id not in _plan_ids(cov):
        raise ContractError(f"id not in planned_items: {task_id}")


def add_done(data: dict, task_id: str, evidence_ids: list, note: str = "") -> dict:
    """登记一个「已完成」的计划项，必须带结果证据。

    只填一个 done 数字等于自称做过；每项都挂证据，才能回头查。
    done 数字由这里自动维护，不再手填。
    """
    _assert_mutable(data)
    task_id = (task_id or "").strip()
    if not task_id:
        raise ContractError("done 项需要 --id（如 http:host:443）")
    ids = [str(x) for x in (evidence_ids or []) if str(x).strip()]
    if not ids:
        raise ContractError("完成项必须用 --evidence 绑定结果证据")
    known = {e.get("id") for e in data.get("evidence") or []}
    missing = [i for i in ids if i not in known]
    if missing:
        raise ContractError(f"evidence id 不存在: {missing}（已登记: {sorted(known)}）")
    cov = data.setdefault("coverage", {"planned": 0, "done": 0, "skipped": []})
    items = cov.setdefault("done_items", [])
    _assert_plan_member(cov, task_id)
    if any(i.get("id") == task_id for i in _skipped_items(cov)):
        raise ContractError(f"done/skip overlap: {task_id}")
    if any(i.get("id") == task_id for i in items):
        raise ContractError(f"done id 重复: {task_id}")
    planned = int(cov.get("planned") or 0)
    if planned and len(items) >= planned:
        raise ContractError(f"完成项已达 planned={planned}，先把 planned 加上去")
    items.append({"id": task_id, "evidence_ids": ids, "note": note, "at": _now()})
    cov["done"] = len(items)
    return data


def _skipped_items(cov: dict) -> list[dict]:
    """把 skipped 统一成 [{id, reason, at}]。旧格式（纯字符串）视为无原因。"""
    out = []
    for item in cov.get("skipped") or []:
        if isinstance(item, dict):
            out.append(item)
        else:
            out.append({"id": str(item), "reason": "", "legacy": True})
    return out


def add_skipped(data: dict, task_id: str, reason: str) -> dict:
    """登记一个「计划内但跳过」的任务。必须有 id 和原因，且不能超过未完成数。

    只允许字符串列表时，把 ["x","x","x",...] 塞满就能让 coverage 看起来齐了 ——
    所以 id 唯一、原因必填、数量封顶三条都在这里挡住。
    """
    _assert_mutable(data)
    task_id = (task_id or "").strip()
    reason = (reason or "").strip()
    if not task_id or not reason:
        raise ContractError("skip 需要 --id 和 --reason（缺原因等于没说）")
    cov = data.setdefault("coverage", {"planned": 0, "done": 0, "skipped": []})
    _assert_plan_member(cov, task_id)
    if any(i.get("id") == task_id for i in cov.get("done_items", [])):
        raise ContractError(f"done/skip overlap: {task_id}")
    items = _skipped_items(cov)
    cov["skipped"] = items
    if any(i.get("id") == task_id for i in items):
        raise ContractError(f"skip id 重复: {task_id}")
    planned, done = int(cov.get("planned") or 0), int(cov.get("done") or 0)
    if planned and len(items) >= max(0, planned - done):
        raise ContractError(
            f"skip 数量超过未完成数（planned {planned}, done {done}, 已 skip {len(items)}）")
    items.append({"id": task_id, "reason": reason, "at": _now()})
    return data


def set_coverage(data: dict, planned: int | None = None, done: int | None = None,
                 skipped: list | None = None) -> dict:
    _assert_mutable(data)
    cov = data.setdefault("coverage", {"planned": 0, "done": 0, "skipped": []})
    if planned is not None:
        if int(planned) < 0:
            raise ContractError(f"planned 不能为负: {planned}")
        cov["planned"] = int(planned)
    if done is not None:
        if int(done) < 0:
            raise ContractError(f"done 不能为负: {done}")
        cov["done"] = int(done)
    if skipped:
        cov["skipped"] = [s if isinstance(s, dict) else {"id": str(s), "reason": "", "legacy": True}
                          for s in skipped]
    return data


_RUNTIME_PLAN_FIELDS = ("target", "task_type", "policy_sha256", "attempt_id")


def _runtime_done_problems(plan: dict, done: dict, evidence: dict) -> list[str]:
    """Re-read executor result bindings; generic manual ledger items have no spec.

    This checks recorded execution identity/status, not vulnerability reproduction
    or cryptographic authenticity of the executor. A partially specified runtime
    plan is rejected rather than silently downgraded to a generic ledger item.
    """
    # Reserved empty fields alone are a generic manual ledger. Declaring a
    # target/type or either nonempty runtime discriminator opts into strict checks.
    if (not plan.get("policy_sha256") and not plan.get("attempt_id")
            and "target" not in plan and "task_type" not in plan):
        return []
    prefix = f"runtime done {done.get('id')}"
    if any(not isinstance(plan.get(field), str) or not plan[field].strip()
           for field in _RUNTIME_PLAN_FIELDS):
        return [prefix + " incomplete plan binding"]
    digest = plan["policy_sha256"]
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        return [prefix + " invalid policy_sha256"]
    problems = []
    for eid in done.get("evidence_ids") or []:
        ev = evidence.get(eid)
        if not ev:
            problems.append(prefix + f" unknown evidence: {eid}")
            continue
        try:
            path = Path(ev.get("path", ""))
            # Parse the exact bytes whose digest was registered, not a second read.
            blob = path.read_bytes()
            if hashlib.sha256(blob).hexdigest() != ev.get("sha256"):
                raise ValueError("evidence hash mismatch")
            result = json.loads(blob)
            if not isinstance(result, dict):
                raise ValueError("result is not an object")
        except (OSError, ValueError, TypeError) as exc:
            problems.append(prefix + f" invalid result {eid}: {exc}")
            continue
        expected = {"target": plan["target"], "task_type": plan["task_type"],
                    "effective_policy_sha256": digest, "attempt_id": plan["attempt_id"]}
        for key, value in expected.items():
            if result.get(key) != value:
                problems.append(prefix + f" {eid} {key} differs from planned_items")
        if result.get("status") not in ("observed", "completed"):
            problems.append(prefix + f" {eid} status is not observed/completed")
    return problems


def _ledger_schema_problems(data: dict) -> list[str]:
    problems = []
    coverage = data.get("coverage")
    if not isinstance(coverage, dict):
        return ["coverage must be an object"]
    for field in ("planned", "done"):
        if type(coverage.get(field)) is not int:
            problems.append(f"coverage.{field} must be an integer")
    for field in ("done_items", "skipped"):
        items = coverage.get(field, [])
        if not isinstance(items, list):
            problems.append(f"coverage.{field} must be a list")
            continue
        for item in items:
            if not (isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"].strip()):
                problems.append(f"coverage.{field} needs object entries with nonempty string ids")
                continue
            if field == "done_items":
                ids = item.get("evidence_ids")
                if not isinstance(ids, list) or any(not isinstance(eid, str) for eid in ids):
                    problems.append("done_items evidence_ids must be a list of strings")
            elif not isinstance(item.get("reason"), str):
                problems.append("skipped reason must be a string")
    for field in ("evidence", "findings"):
        items = data.get(field, [])
        if not isinstance(items, list):
            problems.append(f"{field} must be a list")
            continue
        ids = []
        for item in items:
            if not (isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"].strip()):
                problems.append(f"{field} entries need nonempty string ids")
                continue
            ids.append(item["id"])
            if field == "evidence":
                if not isinstance(item.get("path"), str):
                    problems.append("evidence path must be a string")
            else:
                refs = item.get("evidence_ids", [])
                if not isinstance(refs, list) or any(not isinstance(eid, str) for eid in refs):
                    problems.append("finding evidence_ids must be a list of strings")
        if len(set(ids)) != len(ids):
            problems.append(f"duplicate {field} ids")
    return problems


def verify(data: dict) -> list[str]:
    """Validate delivery ledger/bindings, not automatic technical reproduction."""
    problems: list[str] = _verify_snapshots(data)
    schema_problems = _ledger_schema_problems(data)
    if schema_problems:
        return problems + schema_problems

    if data.get("state") not in ("verify", "delivered"):
        problems.append(f"state is {data.get('state')}, expected verify before delivery")

    if not data.get("scope"):
        problems.append("no scope recorded")

    for idx, ev in enumerate(data.get("evidence", [])):
        path = Path(ev.get("path", ""))
        if not path.is_file():
            problems.append(f"evidence[{idx}] missing on disk: {ev.get('path')}")
            continue
        current = _sha256(path)
        if current != ev.get("sha256"):
            problems.append(
                f"evidence[{idx}] hash changed ({ev.get('path')}): "
                f"recorded {str(ev.get('sha256'))[:12]} now {current[:12]}"
            )

    ev_by_id = {e.get("id"): e for e in data.get("evidence") or []}
    for item in data.get("findings", []):
        if item.get("status") != "confirmed":
            continue
        ids = [str(x) for x in (item.get("evidence_ids") or [])]
        if not ids:
            problems.append(
                f"finding {item.get('id')} 标了 confirmed 但没绑定 evidence_ids（无法证明是这个洞的证据）")
            continue
        problems.extend(_attestation_problems(item, ev_by_id))
        for eid in ids:
            ev = ev_by_id.get(eid)
            if not ev:
                problems.append(f"finding {item.get('id')} 引用的 {eid} 不存在")
            elif ev.get("kind") not in ("poc", "repro", "artifact", "raw"):
                problems.append(
                    f"finding {item.get('id')} 的 {eid} 类型是 {ev.get('kind')}，不算复现证据")

    cov = data.get("coverage") or {}
    try:
        planned, done = int(cov.get("planned") or 0), int(cov.get("done") or 0)
    except (TypeError, ValueError):
        problems.append("coverage.planned/done 不是整数")
        planned, done = 0, 0
    if planned < 0:
        problems.append(f"coverage.planned 为负: {planned}")
    if done < 0:
        problems.append(f"coverage.done 为负: {done}")
    if planned > 0 and done > planned:
        problems.append(f"coverage.done ({done}) 大于 planned ({planned})")
    if planned == 0:
        problems.append(
            "coverage.planned 未登记：没有计划项就不能证明做过测试，"
            "至少登记 1 项（task_contract coverage <契约> --planned N）")
    done_items = cov.get("done_items") or []
    if len(done_items) != done:
        problems.append(
            f"coverage.done={done} 但只登记了 {len(done_items)} 个完成项；"
            f"done 必须由 task_contract done 逐项登记（不能用数字冒充）")
    for i, it in enumerate(done_items):
        if not (it.get("evidence_ids") or []):
            problems.append(f"done_items[{i}] ({it.get('id')}) 没绑定结果证据")
        for eid in it.get('evidence_ids') or []:
            if eid not in ev_by_id:
                problems.append(f"done_items[{i}] unknown evidence id: {eid}")
    done_ids = [it.get('id') for it in done_items]
    if len(set(done_ids)) != len(done_ids):
        problems.append('duplicate done plan ids')
    try:
        plan_ids = set(_plan_ids(cov))
    except ContractError as exc:
        problems.append(str(exc))
        plan_ids = set()
    skipped = _skipped_items(cov)
    skipped_ids = {item.get('id') for item in skipped}
    if set(done_ids) & skipped_ids:
        problems.append('done/skip overlap in planned_items')
    if set(done_ids) | skipped_ids != plan_ids:
        problems.append('done/skip must cover exactly planned_items')
    raw_plans = cov.get('planned_items')
    plans = {item['id']: item for item in (raw_plans if isinstance(raw_plans, list) else [])
             if isinstance(item, dict) and isinstance(item.get('id'), str)}
    for done_item in done_items:
        if done_item.get('id') in plans:
            problems.extend(_runtime_done_problems(plans[done_item['id']], done_item, ev_by_id))
    if skipped:
        ids = [s.get("id") for s in skipped]
        dup = {i for i in ids if ids.count(i) > 1}
        if dup:
            problems.append(f"skipped 有重复 id（覆盖度不可信）: {sorted(dup)[:3]}")
        no_reason = [s.get("id") for s in skipped if not (s.get("reason") or "").strip()]
        if no_reason:
            problems.append(f"skipped 缺原因: {no_reason[:3]}")
        if len(skipped) > max(0, planned - done):
            problems.append(
                f"skipped 数量超过未完成数（planned {planned}, done {done}, skipped {len(skipped)}）")
    if planned and done < planned:
        unexplained = planned - done - len(skipped)
        if unexplained > 0:
            problems.append(
                f"coverage incomplete: planned {planned}, done {done}, "
                f"skipped {len(skipped)}, unexplained {unexplained}"
            )

    if not data.get('deliverables'):
        problems.append('no deliverable recorded')
    registered = {str(Path(ev.get("path", "")).resolve()): ev for ev in data.get("evidence") or []}
    for name in data.get("deliverables", []):
        want = Path(str(name)).expanduser()
        if not want.is_absolute():
            problems.append(f"deliverable 必须是绝对路径（按文件名匹配会串证据）: {name}")
            continue
        key = str(want.resolve())
        if key not in registered:
            problems.append(f"deliverable 没登记成证据: {name}")
        else:
            ev = registered[key]
            if not Path(key).is_file():
                problems.append(f"deliverable 文件不存在: {name}")
            elif _sha256(Path(key)) != ev.get("sha256"):
                problems.append(f"deliverable 内容变了（与登记时哈希不符）: {name}")

    return problems


def close(data: dict) -> dict:
    problems = verify(data)
    data["unmet"] = problems
    if problems:
        if data.get("state") in ("ready", "running", "blocked", "failed"):
            data["state"] = "verify"
        data.setdefault("history", []).append(
            {"at": _now(), "event": "close_refused", "unmet": len(problems)})
        return data
    data["state"] = "delivered"
    data["delivered_at"] = _now()
    data["snapshot_sha256"] = _snapshot_hash(data)
    data.setdefault("history", []).append({"at": _now(), "event": "delivered"})
    return data


# ---------------------------------------------------------------- CLI


def _parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="task_contract", description=(__doc__ or "").splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_new = sub.add_parser("new", help="create a draft contract")
    p_new.add_argument("--target", required=True)
    p_new.add_argument("--operation", default="active", choices=OPERATIONS)
    p_new.add_argument("--task", default="")
    p_new.add_argument("-o", "--out", required=True)

    p_set = sub.add_parser("set", help="update scope / forbidden / egress / deliverables")
    p_set.add_argument("file")
    p_set.add_argument("--scope", action="append", default=None)
    p_set.add_argument("--forbidden", action="append", default=None)
    p_set.add_argument("--egress", default=None)
    p_set.add_argument("--egress-socks5", default=None, help="naabu 用的 socks5 出口，必须显式声明")
    p_set.add_argument("--deliverable", action="append", default=None)

    p_state = sub.add_parser("state", help="move the state machine")
    p_state.add_argument("file")
    p_state.add_argument("state", choices=STATES)

    p_ev = sub.add_parser("evidence", help="register an artifact with its hash")
    p_ev.add_argument("file")
    p_ev.add_argument("--path", required=True)
    p_ev.add_argument("--kind", default="artifact")
    p_ev.add_argument("--note", default="")

    p_f = sub.add_parser("finding", help="record a finding (observed/candidate/confirmed)")
    p_f.add_argument("file")
    p_f.add_argument("--id", required=True)
    p_f.add_argument("--status", required=True, choices=FINDING_STATES)
    p_f.add_argument("--note", default="")
    p_f.add_argument("--target", default="")
    p_f.add_argument("--evidence", default="", help="证据 ID，逗号分隔（confirmed 必填），如 E1,E2")

    p_attest = sub.add_parser("attest", help="record a manual review claim, not automatic reproduction")
    p_attest.add_argument("file")
    p_attest.add_argument("--id", required=True)
    p_attest.add_argument("--reviewer", required=True)
    p_attest.add_argument("--source", required=True)
    p_attest.add_argument("--statement", required=True)
    p_attest.add_argument("--reproduction-evidence", required=True)
    p_attest.add_argument("--negative-control-evidence", required=True)

    p_c = sub.add_parser("coverage", help="record planned/done/skipped")
    p_c.add_argument("file")
    p_c.add_argument("--planned", type=int, default=None)
    p_c.add_argument("--planned-id", action="append", default=None, help="explicit manual plan id (repeatable)")
    p_c.add_argument("--done", type=int, default=None)
    p_c.add_argument("--skipped", action="append", default=None)

    p_done = sub.add_parser("done", help="登记一个已完成项（必须带证据）")
    p_done.add_argument("file")
    p_done.add_argument("--id", required=True, help="如 http:example.com:443")
    p_done.add_argument("--evidence", required=True, help="证据 ID，逗号分隔")
    p_done.add_argument("--note", default="")

    p_re = sub.add_parser("reopen", help="把 delivered 拉回 running 继续补")
    p_re.add_argument("file")
    p_re.add_argument("--reason", default="")

    p_skip = sub.add_parser("skip", help="记录一个计划内跳过的任务（必须有原因）")
    p_skip.add_argument("file")
    p_skip.add_argument("--id", required=True, help="任务标识，如 http-baseline:host:443")
    p_skip.add_argument("--reason", required=True)

    p_v = sub.add_parser("verify", help="check without closing")
    p_v.add_argument("file")

    p_close = sub.add_parser("close", help="close; refuses delivery while conditions are unmet")
    p_close.add_argument("file")

    p_show = sub.add_parser("show", help="print a summary")
    p_show.add_argument("file")
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv if argv is not None else sys.argv[1:])
    if args.cmd == "new":
        with transaction(args.out, initial=new(args.target, args.operation, args.task)) as data:
            result = {"created": args.out, "state": data["state"]}
        print(json.dumps(result, ensure_ascii=False))
        return 0
    with transaction(args.file) as data:
        return _main_locked(args, data)


def _main_locked(args: argparse.Namespace, data: dict) -> int:

    if args.cmd == "attest":
        attest_finding(data, args.id, reviewer=args.reviewer, source=args.source,
                       statement=args.statement, reproduction_evidence_id=args.reproduction_evidence,
                       negative_control_evidence_id=args.negative_control_evidence)
        print("manual attestation recorded; finding status unchanged; no automatic verification")
        return 0

    if args.cmd == "set":
        _assert_mutable(data)
        if args.scope:
            data["scope"] = list(args.scope)
        if args.forbidden:
            data["forbidden"] = list(args.forbidden)
        if args.egress is not None:
            data["egress"] = args.egress
        if args.egress_socks5 is not None:
            data["egress_socks5"] = args.egress_socks5
        if args.deliverable:
            data["deliverables"] = list(args.deliverable)
        print("updated")
        return 0

    if args.cmd == "state":
        set_state(data, args.state)
        print(f"state={data['state']}")
        return 0

    if args.cmd == "evidence":
        add_evidence(data, args.path, args.kind, args.note)
        last = (data.get("evidence") or [])[-1]
        print(f"{last.get('id')}  {Path(last.get('path','')).name}  "
              f"{last.get('bytes')}B  sha256={str(last.get('sha256'))[:12]}")
        return 0

    if args.cmd == "finding":
        ids = [x.strip() for x in (args.evidence or "").split(",") if x.strip()]
        add_finding(data, args.id, args.status, args.note, args.target, ids)
        print(f"findings={len(data['findings'])}")
        return 0

    if args.cmd == "coverage":
        if args.planned_id is not None:
            _assert_mutable(data)
            ids = args.planned_id
            if any(not ident.strip() for ident in ids) or len(set(ids)) != len(ids):
                raise ContractError("planned ids must be nonempty and unique")
            if args.planned is not None and args.planned != len(ids):
                raise ContractError("planned count differs from --planned-id count")
            data['coverage']['planned_items'] = [{'id': ident} for ident in ids]
            args.planned = len(ids)
        set_coverage(data, args.planned, args.done, args.skipped)
        print(json.dumps(data["coverage"], ensure_ascii=False))
        return 0

    if args.cmd == "done":
        ids = [x.strip() for x in (args.evidence or "").split(",") if x.strip()]
        add_done(data, args.id, ids, args.note)
        print(f"done={data['coverage']['done']}/{data['coverage'].get('planned') or '?'}")
        return 0

    if args.cmd == "reopen":
        reopen(data, args.reason)
        print("reopened -> running")
        return 0

    if args.cmd == "skip":
        add_skipped(data, args.id, args.reason)
        print(f"skipped={len(_skipped_items(data['coverage']))}")
        return 0

    if args.cmd == "verify":
        problems = verify(data)
        if not problems:
            print("OK: all delivery conditions met")
            return 0
        print("UNMET:")
        for p in problems:
            print("  -", p)
        return 1

    if args.cmd == "close":
        data = close(data)
        if data["unmet"]:
            print(f"NOT DELIVERED ({len(data['unmet'])} unmet):")
            for p in data["unmet"]:
                print("  -", p)
            return 1
        print("delivered")
        return 0

    if args.cmd == "show":
        summary = {
            "task": data.get("task"), "target": data.get("target"),
            "operation": data.get("operation"), "state": data.get("state"),
            "scope": data.get("scope"), "egress": data.get("egress"),
            "evidence": len(data.get("evidence", [])),
            "findings": [(f.get("id"), f.get("status")) for f in data.get("findings", [])],
            "coverage": data.get("coverage"), "unmet": data.get("unmet", []),
        }
        print(json.dumps(summary, ensure_ascii=False, indent=1))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
