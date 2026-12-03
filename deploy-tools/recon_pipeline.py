#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""信息收集流水线：一条命令跑完 子域 → 存活 → 指纹 → 端口。

为什么要有这个：以前"先收集信息"是一句提示，模型每次凭记忆拼命令，顺序和参数都不稳定，
产物散在各处，下次还要重新拼。这里把顺序、去重、归档、契约登记全部钉死。

用法
  python3 recon_pipeline.py -d example.com                          # 子域+存活+指纹
  python3 recon_pipeline.py -d example.com --ports                  # 再加端口扫描（top100）
  python3 recon_pipeline.py -d example.com --contract <契约.json>    # 产物自动登记进任务契约
  python3 recon_pipeline.py -d example.com --skip-sub   # 已经有一批子域时跳过 subfinder

产物（默认 /root/apks/recon/<domain>/）
  subs.txt       subfinder 原始输出
  hosts.txt      去重后的全部主机（含主域）
  live.jsonl     httpx 逐行 JSON（状态码/标题/技术栈/CDN）
  live.txt       存活 URL 清单
  tech.txt       技术栈汇总（出现次数排序）
  ports.txt      端口（--ports 时）
  summary.json   统计 + 生成时间 + 工具版本

全部走 mihomo（默认 127.0.0.1:7890），可用 --proxy 覆盖，--no-proxy 关掉。
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import tempfile
import stat
from collections import Counter
from datetime import datetime
from pathlib import Path

GOBIN = Path("/root/go/bin")
RECON_BASE = Path(os.environ.get("HERMES_RECON_BASE", "/root/apks/recon"))


def _repo_root() -> Path:
    """Resolve source checkout or explicit deployed-script repository setting."""
    configured = os.environ.get('HERMESYF_REPO')
    candidates = [Path(configured).expanduser()] if configured else list(Path(__file__).resolve().parents)
    for candidate in candidates:
        root = candidate.resolve()
        if (root / 'yf_tools/scope.py').is_file() and (root / 'yf_tools/task_contract.py').is_file():
            return root
    raise SystemExit('无法定位 HermesYF 仓库；部署脚本请设置 HERMESYF_REPO 为实际仓库路径')


def _clean_domain(raw: str) -> str:
    """Accept a bare IDNA domain or IP, never a URL/path as output dirname."""
    sys.path.insert(0, str(_repo_root()))
    from yf_tools.scope import normalize_host
    value = (raw or '').strip()
    try:
        address = ipaddress.ip_address(value)
        if '%' not in value:
            return address.compressed
    except ValueError:
        pass
    host = normalize_host(value)
    if host and '.' in host and not any(c in value for c in '/:@?#\\'):
        return host
    raise SystemExit(f'域名或 IP 不合法: {raw!r}')


def _norm_egress(value: str) -> str:
    v = (value or "").strip().lower()
    for pre in ("http://", "https://", "socks5://", "socks5h://"):
        if v.startswith(pre):
            v = v[len(pre):]
    return v.rstrip("/")


def tool(name: str) -> str | None:
    p = shutil.which(name) or (str(GOBIN / name) if (GOBIN / name).exists() else None)
    return p


def run(cmd: list[str], timeout: int, env: dict | None = None, quiet: bool = True) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           env={**os.environ, **(env or {})})
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", errors="replace")
        return 124, out, f"{err}\ntimeout {timeout}s"
    except FileNotFoundError:
        return 127, "", f"{cmd[0]} not found"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-d", "--domain", required=True)
    ap.add_argument("-o", "--out", default="")
    ap.add_argument("--contract", default="")
    ap.add_argument("--ports", action="store_true", help="跑 naabu top100")
    ap.add_argument("--skip-sub", action="store_true", help="跳过 subfinder（已有 subs.txt 时）")
    ap.add_argument("--proxy", default="http://127.0.0.1:7890")
    ap.add_argument("--socks5", default="", help="naabu 专用 socks5（如 socks5://127.0.0.1:7891）；不给则 --ports 拒绝执行")
    ap.add_argument("--no-proxy", action="store_true")
    ap.add_argument("--allow-outside", action="store_true",
                    help="允许 --out 落在 ~/apks/recon 之外（只给测试用，契约场景别开）")
    ap.add_argument("--timeout", type=int, default=600, help="单步超时秒")
    args = ap.parse_args()

    domain = _clean_domain(args.domain)

    if args.contract and args.allow_outside:
        raise SystemExit("契约场景不允许 --allow-outside（产物必须在受保护目录内）")
    outdir = Path(args.out or (RECON_BASE / domain)).resolve()
    base = RECON_BASE.resolve()
    if not args.allow_outside and base not in outdir.parents and outdir != base:
        raise SystemExit(f"--out 必须在 {base} 之内（防路径穿越）: {outdir}")

    proxy = "" if args.no_proxy else args.proxy

    # 契约是硬约束：侦察不能绕开任务范围、出口和禁打清单
    cdata = {}
    if args.contract:
        try:
            cdata = json.loads(Path(args.contract).read_text(encoding="utf-8"))
        except Exception as exc:
            raise SystemExit(f"契约读不了: {exc}")
        if not isinstance(cdata, dict) or cdata.get("kind") != "yf_task_contract":
            raise SystemExit("契约格式无效，拒绝执行")
        st = str(cdata.get("state") or "")
        if st not in ("ready", "running"):
            raise SystemExit(f"契约 state={st!r}，只有 ready/running 可以执行")
        c_egress = str(cdata.get("egress") or "").strip()
        if not c_egress:
            raise SystemExit("契约没写 egress，拒绝执行")
        if args.no_proxy:
            raise SystemExit("契约要求走代理，--no-proxy 与契约冲突，拒绝执行")
        if _norm_egress(args.proxy) != _norm_egress(c_egress):
            raise SystemExit(f"--proxy {args.proxy} 与契约 egress {c_egress} 不一致，拒绝执行")
        c_socks = str(cdata.get("egress_socks5") or "").strip()
        if args.ports:
            # 端口扫描是唯一用 socks5 的步骤：只校验主机不够，同机两个实例照样换出口
            if not c_socks:
                raise SystemExit(
                    "契约未声明 egress_socks5，--ports 拒绝执行"
                    "（无法证明 naabu 走契约出口，先在契约里写 egress_socks5）")
            if _norm_egress(args.socks5) != _norm_egress(c_socks):
                raise SystemExit(
                    f"--socks5 {args.socks5} 与契约 egress_socks5 {c_socks} 不一致，拒绝执行")
        elif args.socks5:
            s_host = _norm_egress(args.socks5).rsplit(":", 1)[0]
            e_host = _norm_egress(c_egress).rsplit(":", 1)[0]
            if s_host != e_host:
                raise SystemExit(
                    f"--socks5 {args.socks5} 与契约 egress {c_egress} 不是同一个出口主机，拒绝执行")
    repo = _repo_root()
    try:
        sys.path.insert(0, str(repo))
        from yf_tools.scope import normalize_host, target_allowed, target_forbidden
    except Exception as exc:
        raise SystemExit(f"无法加载范围校验器，拒绝执行: {exc}")
    scope = cdata.get("scope") if args.contract else [domain, '*.' + domain]
    forbidden = cdata.get("forbidden", []) if args.contract else []
    if not isinstance(scope, list) or not scope:
        raise SystemExit("契约没有有效 scope，拒绝执行")
    if not isinstance(forbidden, list):
        raise SystemExit("契约 forbidden 不是列表，拒绝执行")
    for entry in scope + forbidden:
        if not isinstance(entry, str) or not entry.strip():
            raise SystemExit(f"无效范围条目: {entry!r}")
        value = entry.strip()
        if "://" not in value and "/" in value:
            try:
                ipaddress.ip_network(value, strict=False)
            except ValueError:
                raise SystemExit(f"无效 CIDR: {entry!r}")
        elif not normalize_host(value[2:] if value.startswith("*.") else value):
            raise SystemExit(f"无效范围 host: {entry!r}")

    def rejection(target: str) -> str:
        if not normalize_host(target):
            return 'invalid_host'
        if target_forbidden(target, forbidden):
            return 'forbidden'
        if not target_allowed(target, scope):
            return 'outside_scope'
        return ''

    if reason := rejection(domain):
        raise SystemExit(f"{domain} 被范围校验拒绝: {reason}")

    outdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    outdir.chmod(0o700)

    summary: dict = {"kind": "recon_pipeline_run", "schema_version": 1, "domain": domain, "started": datetime.now().isoformat(timespec="seconds"),
                     "steps": {}, "tools": {}, "errors": [], "rejected": []}
    errors: list[str] = summary["errors"]
    artifacts = set()

    def write_artifact(name: str, content: str) -> None:
        target = outdir / name
        if target.is_symlink() or (target.exists() and not stat.S_ISREG(target.lstat().st_mode)):
            raise SystemExit(f'产物不是普通文件: {target}')
        fd, tmp = tempfile.mkstemp(prefix='.' + name, dir=outdir)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as fh:
                os.fchmod(fh.fileno(), 0o600)
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        artifacts.add(name)

    def fail(msg: str) -> None:
        errors.append(msg)
        print(f"  !! {msg}")

    def note(step: str, **kw):
        bad = kw.get("error") or kw.get("rc", 0) != 0 or kw.get("invalid_records", 0) > 0
        kw["status"] = "failed" if bad else ("skipped" if kw.get("skipped") else "completed")
        summary["steps"][step] = kw
        print(f"  [{step}] " + "  ".join(f"{k}={v}" for k, v in kw.items()))

    print(f"=== recon {domain} → {outdir} ===")

    # 1. 子域
    subs: list[str] = []
    subs_file = outdir / "subs.txt"
    try:
        ipaddress.ip_address(domain)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        write_artifact("subs.txt", "")
        note("subdomains", count=0, skipped=True, reason="IP has no subdomains")
    elif not args.skip_sub:
        sf = tool("subfinder")
        if not sf:
            fail("subfinder 缺失，跳过子域枚举（后续只有主域）")
            note("subdomains", count=0, error="subfinder missing")
        else:
            env = {"HTTPS_PROXY": proxy, "HTTP_PROXY": proxy} if proxy else {}
            rc, so, se = run([sf, "-d", domain, "-all", "-silent", "-timeout", "10"], args.timeout, env)
            write_artifact("subfinder.stdout.txt", so)
            write_artifact("subfinder.stderr.txt", se)
            subs = sorted({l.strip().lower() for l in so.splitlines() if l.strip()})
            write_artifact("subs.txt", "\n".join(subs) + ("\n" if subs else ""))
            if rc != 0:
                fail(f"subfinder 退出码 {rc}: {se.strip().splitlines()[-1][:80] if se.strip() else ''}")
            note("subdomains", count=len(subs), rc=rc, err=se.strip().splitlines()[-1][:80] if se.strip() else "")
    elif subs_file.exists() or subs_file.is_symlink():
        if subs_file.is_symlink() or not stat.S_ISREG(subs_file.lstat().st_mode):
            raise SystemExit(f'缓存不是普通文件: {subs_file}')
        cached = subs_file.read_text(encoding='utf-8')
        write_artifact('subs.txt', cached)
        subs = [l.strip() for l in cached.splitlines() if l.strip()]
        note("subdomains", count=len(subs), source="cached")
    else:
        fail('--skip-sub 但 subs.txt 缓存不存在')
        note('subdomains', count=0, error='cache missing')

    hosts = set()
    for candidate in sorted(set(subs) | {domain}):
        reason = rejection(candidate)
        if reason:
            summary['rejected'].append({'target': candidate, 'reason': reason, 'stage': 'discovery'})
        else:
            hosts.add(normalize_host(candidate))
    hosts = sorted(hosts)
    write_artifact("hosts.txt", "\n".join(hosts) + "\n")
    note("hosts", total=len(hosts))
    write_artifact("scope-manifest.json", json.dumps({
        "kind": "recon_scope_manifest", "schema_version": 1,
        "scope": scope, "forbidden": forbidden, "accepted": hosts,
        "rejected": summary["rejected"],
    }, ensure_ascii=False, indent=1))

    # 2/3. 存活 + 指纹
    hx = tool("httpx")
    live: list[dict] = []
    if not hx:
        fail("httpx 缺失，无法做存活探测")
        note("live", count=0, error="httpx missing")
    else:
        cmd = [hx, "-l", str(outdir / "hosts.txt"), "-silent", "-json",
               "-status-code", "-title", "-tech-detect", "-ip", "-cname",
               "-threads", "50", "-timeout", "8", "-retries", "1"]
        if proxy:
            cmd += ["-http-proxy", proxy]
        rc, so, se = run(cmd, args.timeout)
        write_artifact('httpx.stdout.txt', so)
        write_artifact('httpx.stderr.txt', se)
        invalid_records = 0
        for number, line in enumerate(so.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError('record is not an object')
                url = record.get('url')
                code = record.get('status_code')
                techs = record.get('tech', [])
                if not isinstance(url, str) or not url.lower().startswith(('http://', 'https://')):
                    raise ValueError('missing HTTP URL')
                if type(code) is not int or not 100 <= code <= 599:
                    raise ValueError('invalid status_code')
                if not isinstance(techs, list) or any(not isinstance(t, str) or not t for t in techs):
                    raise ValueError('invalid tech list')
                for field in ('url', 'input'):
                    if field == 'input' and field not in record:
                        continue
                    target = record[field]
                    if not isinstance(target, str) or rejection(target) or normalize_host(target) not in hosts:
                        raise ValueError(f'{field} is not an approved input host')
                live.append(record)
            except (json.JSONDecodeError, ValueError) as exc:
                invalid_records += 1
                fail(f'httpx line {number}: {exc}')
        write_artifact("live.jsonl", "\n".join(json.dumps(x, ensure_ascii=False) for x in live))
        urls = sorted({x.get("url") or x.get("input", "") for x in live if x.get("url") or x.get("input")})
        write_artifact("live.txt", "\n".join(urls) + "\n")
        tech = Counter()
        for x in live:
            for t in (x.get("tech") or []):
                tech[t] += 1
        write_artifact("tech.txt",
            "\n".join(f"{t}\t{n}" for t, n in tech.most_common()) + ("\n" if tech else ""))
        codes = Counter(str(x.get("status_code")) for x in live)
        if rc != 0:
            fail(f"httpx 退出码 {rc}: {se.strip().splitlines()[-1][:80] if se.strip() else ''}")
        elif not live:
            fail("httpx 没有任何存活结果（0 行）—— 可能全站挂了，也可能参数/代理不对")
        note("live", count=len(live), invalid_records=invalid_records, codes=dict(codes.most_common(6)),
             techs=len(tech), rc=rc,
             err=se.strip().splitlines()[-1][:80] if se.strip() else "")

    # 4. 端口（可选）
    if args.ports:
        nb = tool("naabu")
        if not nb:
            fail("naabu 缺失，跳过端口扫描")
            note("ports", error="naabu missing")
        elif not args.socks5:
            # 以前把 http://…:7890 硬替换成 socks5://…:7891，纯靠猜端口：
            # 自定义代理时映射错、7891 没监听时 naabu 可能裸连。
            fail("--ports 需要显式 --socks5（不猜端口映射），已跳过端口扫描")
            note("ports", error="socks5 not specified")
        else:
            # Rebuild from approved memory, never trust a prior tool's file writes.
            if any(rejection(h) for h in hosts):
                raise SystemExit('端口输入范围校验失败')
            write_artifact('hosts.txt', '\n'.join(hosts) + '\n')
            cmd = [nb, "-list", str(outdir / "hosts.txt"), "-top-ports", "100", "-silent",
                   "-rate", "500", "-timeout", "1500"]
            cmd += ["-proxy", args.socks5]
            rc, so, se = run(cmd, args.timeout)
            write_artifact('naabu.stdout.txt', so)
            write_artifact('naabu.stderr.txt', se)
            port_lines, invalid_records = [], 0
            for number, line in enumerate(so.splitlines(), 1):
                if not line.strip():
                    continue
                value = line.strip()
                host, sep, port = value.rpartition(':')
                if (not sep or not port.isdecimal() or not 1 <= int(port) <= 65535
                        or not normalize_host(value) or rejection(value)
                        or normalize_host(value) not in hosts):
                    invalid_records += 1
                    fail(f'naabu line {number}: invalid or unapproved host:port')
                else:
                    port_lines.append(value)
            write_artifact("ports.txt", '\n'.join(port_lines) + ('\n' if port_lines else ''))
            if rc != 0:
                fail(f"naabu 退出码 {rc}: {se.strip()[-160:]}")
            note("ports", lines=len(port_lines), invalid_records=invalid_records, rc=rc,
                 err=se.strip().splitlines()[-1][:80] if se.strip() else "")

    # 5. 收尾
    summary["finished"] = datetime.now().isoformat(timespec="seconds")
    for t in ("subfinder", "httpx", "nuclei", "naabu"):
        p = tool(t)
        if p:
            rc, so, _ = run([p, "-version"], 10)
            summary["tools"][t] = (so.splitlines()[0][:60] if so else "installed")
    def publish_summary() -> None:
        summary['status'] = 'completed_with_errors' if errors else 'completed'
        summary['exit_code'] = 1 if errors else 0
        summary['artifacts'] = sorted(artifacts | {'summary.json'})
        summary['artifact_paths'] = [str(outdir / name) for name in summary['artifacts']]
        write_artifact('summary.json', json.dumps(summary, ensure_ascii=False, indent=1))

    def register(name: str) -> bool:
        fp = outdir / name
        try:
            pr = subprocess.run([sys.executable, '-m', 'yf_tools.task_contract', 'evidence',
                                 str(Path(args.contract).resolve()), '--path', str(fp), '--kind', 'recon'],
                                cwd=repo, capture_output=True, text=True, timeout=30)
            if pr.returncode:
                raise ValueError(f'rc={pr.returncode}: {(pr.stderr or "").strip()[:160]}')
            recorded = json.loads(Path(args.contract).read_text(encoding='utf-8'))
            digest = hashlib.sha256(fp.read_bytes()).hexdigest()
            if not any(e.get('path') == str(fp) and e.get('sha256') == digest
                       for e in recorded.get('evidence', [])):
                raise ValueError('read-back missing matching path/hash')
            return True
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            fail(f'契约登记失败 {name}: {exc}')
            return False

    # Summary is finalized after all other evidence, then registered last.
    if args.contract:
        for name in sorted(artifacts):
            register(name)
    publish_summary()
    if args.contract and not register('summary.json'):
        publish_summary()
        # If the first summary registration transiently failed, bind final bytes.
        if not register('summary.json'):
            publish_summary()

    print(f'\n产物目录 {outdir}')
    for name in sorted(artifacts):
        print(f'  {name:<20} {(outdir / name).stat().st_size:>10,} B')
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
