# 部署与更新

## 一键安装（当前入口）

```bash
curl -fsSL https://raw.githubusercontent.com/llyufenggotest/HermesYF/main/deploy.sh | bash
```

Debian/Ubuntu x86_64/arm64 自动安装系统依赖、校验固定工具归档、配置 Hermes 环境、同步技能/脚本、构建并验证 MCP。不需要手填 SHA/Bun 变量。现有配置/记忆保留，覆盖文件先备份，不自动重启 Gateway。

软件装好与个人配置分开：缺模型密钥或自己的代理配置时标记 pending；软件依赖/MCP 真失败返回非零。装好后用 `hermes setup` 配模型。`scripts/deploy_check.sh --json --installation` 验软件安装，默认严格模式验运行环境。

版本由 `deploy/versions.json` 提供；本次仓库提交解析一次后固定。自带 MCP 锁文件通过哈希核对后 frozen 构建。普通安装无需预装 Bun/扫描器。

普通安装不需版本变量；复现指定版本可设置完整 HERMESYF_REF。


## 当前单目标入口

```sh
python3 -m yf_tools.workflow --target https://example.test/ --output-dir /private/new-run --proxy http://127.0.0.1:7890
python3 -m yf_tools.workflow --target https://example.test/ --output-dir /private/new-run --resume
```

默认根路径执行 HTTP、指定端口连通性和两项自带只读候选模板；实际覆盖、not_tested、证据和契约交付门分别记录。不是任意目标全面漏洞挖掘的保证。

## 后续配置

装好后执行 `hermes setup` 配个人模型，提供自己的代理出口再运行严格就绪检查。默认健康检查不会用安装成功冒充网络/模型已配置。

## 更新与备份

已有目录仅允许干净工作区与快进更新。受管理文件覆盖前生成私有备份，不覆盖个人身份、记忆或业务设置。自动 prune 停用。

更新已有机器一条命令（不设 `HERMESYF_REF` 时自动解析 `origin/main`；设置完整 40 位 SHA 可固定版本）：

```bash
bash ~/HermesYF/update.sh
```

更新后 `hermes gateway restart` 让新人格锚加载。

安装器会装御风人格：`SOUL-yufeng.md → ~/.hermes/SOUL.md`、`AGENTS-yufeng.md → ~/AGENTS.md`（已有自定义内容保留），并把 `yufeng-armor` 插件装到 `~/.hermes/plugins/` 后执行 `hermes plugins enable yufeng-armor`。**插件没 enable，每轮 `pre_llm_call` 的角色锚就不注册，模型会按厂商默认对齐拒绝（“不听话”）**；`deploy_check.sh --installation` 的 `plugin` 项会检查它是否 enabled。
