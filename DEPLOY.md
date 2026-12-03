# 部署与更新

> 当前固定版本部署：`deploy.sh` 要求 `HERMESYF_REF`、`BLITZSTRIKE_REF`（完整提交 SHA）、`BUN_VERSION`、`BUN_SHA256`；先准备并核验扫描器与代理依赖。缺依赖/MCP不可用会失败，不自动写入凭据或运行远程 Bun installer。`update.sh` 要求 `HERMESYF_REF`，只快进更新，脏工作区拒绝；`--prune` 已停用。安装器保留既有 SOUL/AGENTS/配置与私有记忆，技能/脚本覆盖前备份。下方旧部署记录仅为历史，不作为当前可执行安装命令；当前接口见 `yf_tools/REMEDIATION.md`、`scripts/deploy_check.sh --json` 和各安装器参数。

## 当前单目标入口

```sh
python3 -m yf_tools.workflow --target https://example.test/ --output-dir /private/new-run --proxy http://127.0.0.1:7890
python3 -m yf_tools.workflow --target https://example.test/ --output-dir /private/new-run --resume
```

默认根路径执行 HTTP、指定端口连通性和两项自带只读候选模板；实际覆盖、not_tested、证据和契约交付门分别记录。不是任意目标全面漏洞挖掘的保证。

## 历史部署记录（接口已替换）

## 首次部署（干净机器）

```bash
curl -fsSL https://raw.githubusercontent.com/llyufenggotest/HermesYF/main/deploy.sh | bash
```

仓库目前是公开的，上面这条直接可用。<br>
若以后改回私有，改成带 token 的写法：

```bash
export HERMESYF_TOKEN=ghp_xxx      # 能读 HermesYF 的 PAT
curl -fsSL -H "Authorization: token $HERMESYF_TOKEN" \
  https://raw.githubusercontent.com/llyufenggotest/HermesYF/main/deploy.sh | bash
```

deploy.sh 两种都支持：有 token 就用 token clone，没有就走公开 URL。凭据会写进 `~/.git-credentials`（0600），token 不会留在 `.git/config` 里，后续 `update.sh` 直接可用。

装完后：

```bash
source /root/HermesYF/activate
hermes setup                    # 配 API key
hermes gateway restart
```

## 已经部署过，要更新

一条命令：

```bash
bash /root/HermesYF/update.sh
```

它会：拉最新代码 → 同步人格 / 技能 / 运维脚本 → 报告技能数变化。
**不重装 Hermes 本体**，几十秒完成。

变体：

```bash
bash /root/HermesYF/update.sh --mcp      # 同时重装 Blitz Strike MCP（188 工具）
bash /root/HermesYF/update.sh --prune    # 完全对齐：删掉仓库里已不存在的技能
bash /root/HermesYF/update.sh --prune --mcp
```

`--prune` 只清理 `skills/security`、`skills/pentest`、`skills/media` 三个仓库管理的目录，
**自己加的技能（其它目录）不会被动**。

更新完重启网关生效：

```bash
hermes gateway restart
```

## 部署后应该有什么

```
357 个技能
├── skills/security/    60   渗透流程 + 实战沉淀（blitzstrike 39 + 自建专项）
├── skills/pentest/     236  狩猎方法论 + 攻击执行（hunt-* / offensive-*）
└── skills/            其它  非渗透技能（创作、文档、研究等）

~/.hermes/SOUL.md           御风人格
~/AGENTS.md                 工作指南（含目标→技能映射表 + 开工自检硬规则）
~/.hermes/plugins/yufeng-armor/
~/.hermes/memories/         MEMORY.md + USER.md
/root/pentest/kickoff.py    开工自检（AGENTS.md 硬规则依赖它）
/root/pentest/preach_scan.py    说教逐行扫描
/root/pentest/skill_audit.py    技能审计（说教/重叠/质量）
```

自检：

```bash
find ~/.hermes/skills -name SKILL.md | wc -l        # 期望 351（朋友机器，不含本机实战技能）
python3 /root/pentest/kickoff.py example.com     # 应无命中（新目标）
```

## 常见问题

**技能数是 356 或 358，不是 357**
自己加过或删过技能。跑 `update.sh --prune` 对齐，或忽略（不影响使用）。

**更新后技能没变化**
`install-yufeng.sh` 是全量同步，会覆盖同名技能但不会删除。确认代码确实更新了：
`cd /root/HermesYF && git log --oneline -1`

**kickoff.py 找不到**
旧版部署没有这个文件。跑一次 `bash /root/HermesYF/update.sh` 就有了；
它由 `deploy-tools/` 目录提供，`install-yufeng.sh` 会复制到 `/root/pentest/`。

**想回到干净状态**
`update.sh --prune` 后再手动删掉不想要的技能目录即可。
不要删 `skills/security`、`skills/pentest`，那是核心内容。
