# HermesYF audit-remediation release notes

## Implemented

- Default runner executes its declared supported task set; explicit subsets report omissions.
- Shared host/wildcard/CIDR scope matching, exclusions on discovered assets and numeric destinations.
- Numeric HTTP CONNECT/SOCKS routing with no direct fallback; explicit loopback labs only for direct transport.
- Proxy port checks are labelled proxied_tcp_connect, not Nmap service detection.
- Bounded capture, absolute deadlines, structured parsing and partial-result states.
- Reviewed JSON/YAML-subset HTTP templates with content hashes and bounded request enforcement.
- Target-driven workflow: inventory, generated policy, three baseline task types, immutable per-attempt evidence, report and contract delivery gate. Root-path default templates detect directory-index/debug-trace candidates only.
- Contract transactions, per-attempt/spec binding, exact done/skip partition, sealed resume validation, conflict-free initialization and partial manifests.
- Manual finding attestation is explicitly a human claim, not automatic vulnerability reproduction.
- Recon failure propagation, all-artifact registration/readback and protected output paths.
- Deployment readiness fails on missing dependencies, invalid YAML, disabled/unusable MCP or manifest mismatch. Installers preserve local changes and backups; immutable refs/Bun hashes are explicit inputs.
- Optional research-context plugin uses the current dict hook protocol and ordinary scope/evidence instructions. Existing SOUL/AGENTS are not overwritten.

## Actual acceptance

Local isolated network regression at this revision's worktree: 272 tests, no failures (83.299s). Includes real localhost HTTP/CONNECT, Nmap, Nuclei, template controls, dead proxy, deadlines, report/contract verification and negative/fault-injection tests. A real configured model completed the single-target workflow with no supplied policy file; generated report and sealed contract were read back. Model validation is a bounded example, not a success-rate benchmark.

## Remaining capability limits

- Exact-target workflow is not a universal vulnerability-research engine. Subdomain enumeration remains an explicit recon stage, not implicit scope expansion.
- No automatic authenticated business-logic or multi-role verification without fixtures; candidate templates do not become confirmed findings.
- Template executor accepts the documented conservative HTTP subset, not all community templates/code/headless/javascript.
- Proxy TCP checks are connectivity, not banner/service/version enumeration.
- Unknown interrupted attempts are reconciled, not blindly repeated. New active testing uses a new explicit attempt/run.
- Egress routing in wrappers does not sandbox a malicious scanner binary; process/network isolation remains a separate deployment layer.
- Full upstream test suite and clean-VPS reinstall are not represented by the YF-specific regression.

## Usage

```sh
python3 -m yf_tools.workflow --target https://example.test/ --output-dir /private/new-run --proxy http://127.0.0.1:7890
python3 -m yf_tools.workflow --target https://example.test/ --output-dir /private/new-run --resume
```

For exact supported capabilities and policy fields see `skills/security/hermesyf-authorized-assessment/SKILL.md`. Existing deployment updates should preserve configuration, local skills, memories and services rather than rerun an unreviewed system installation.
