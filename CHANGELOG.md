# 更新日志

本项目遵循语义化版本。日期格式：YYYY-MM-DD。

## 0.1.0 — 首个开源版本

### 新增

- 公开开源版本，以 GNU GPL v3.0 授权（`LICENSE`）。
- `config.example.json` / `auth.example.json` 配置模板，首次启动自动生成 `config.json`。
- 中英文 README、`SECURITY.md`、`CONTRIBUTING.md`、`THIRD_PARTY_NOTICES.md`。
- README 增加作者自述「为什么开源这个项目」：项目缘起、设计原则（功能即插件）、实战边界与后续计划。
- `scripts/scan_secrets.py`：发布前密钥与隐私扫描（密钥特征、手机号、私网地址等）。

### 安全

- Web 登录不再使用固定默认密码：改为 `WEB_PASSWORD` 环境变量 > `auth.json` > 首次启动随机生成；`auth.json` 支持 `sha256:<hex>` 哈希存储。
- Flask 会话密钥不再硬编码：改为 `FLASK_SECRET_KEY` 环境变量 > `.flask_secret` 自动生成 > 进程内随机。
- 启动横幅不再打印默认账号密码；非回环监听时打印暴露风险告警。
- API 客户端默认校验 TLS 证书（`openai.verify_ssl`，默认 `true`），关闭时记录告警。
- 新增 `config.py` 配置校验：`verify_ssl` 关闭时给出警告。

### 修复

- `config.py` 中 `List` 未导入导致 Python < 3.14 下 `_validate_config` 抛 `NameError`。

### 变更（相对内部版本）

- 移除仓库中的真实凭证、API Key、内网目标、日志、会话历史与运行时工作区。
- `workflows/备用禁止读取.md` 更名为 `workflows/red-team-agent.md`。
- `ARL_API_Endpoints.md` 中的目标地址替换为占位符。
- 清理未被引用的遗留前端文件与重复备份文件，去重内嵌的 src-hunter 语料副本（保留 `skills/lib/src_hunter_references/` 一份，含上游 MIT 许可与归属）。
- 语料中公开披露报告内残留的历史令牌替换为 `<REDACTED>`，以满足 GitHub push protection 要求；报告正文与结构不变。覆盖类别：npm `_authToken`、AWS 临时凭据 JSON（AccessKeyId / SecretAccessKey / Token）、Salesforce 会话、Facebook Access Token、Google API Key、GitHub 令牌、PEM 私钥块（保留头尾标记，块体替换）。
- `scripts/scan_secrets.py` 改为对第三方语料目录执行「令牌专项规则」，并把上述新增类别一并纳入，避免再次把真实令牌带进仓库。
