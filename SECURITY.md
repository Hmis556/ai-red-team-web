# 安全策略 / Security Policy

## 本工具的风险模型

AI Red-Team Web 是一个**主动安全测试框架**，它有意提供以下高权限能力：

- `run_command` / `run_python`：在运行它的主机上执行系统命令与任意 Python 代码；
- 文件读写、追加、列目录、删除（`demo_mode` 关闭时可作用于任意路径）；
- 任意出站 HTTP/WebSocket 请求、端口探测、字典爆破；
- 凭证落盘（`credentials.json`），内含登录态与 Cookie。

因此**它不是可以随便暴露在公网的 Web 应用**。默认配置以最小暴露面运行：

| 默认值 | 含义 |
|---|---|
| 监听 `127.0.0.1` | 仅本机可访问；非回环监听会打印告警 |
| `agent.demo_mode = true` | 文件操作限制在 `workspace/<session>/`，拒绝路径穿越 |
| 随机登录密码 | 首次启动生成，sha256 存储；可用 `WEB_PASSWORD` 或 `auth.json` 覆盖 |
| 随机 Flask 会话密钥 | 首次启动生成并写入 `.flask_secret` |
| `openai.verify_ssl = true` | 默认校验 API 端点 TLS 证书 |

## 部署建议

1. 只在隔离环境（本地主机 / 专用测试机 / 容器）中运行。
2. 需要远程访问时，务必在反向代理后加身份认证与 IP 白名单，不要直接 `--host 0.0.0.0` 暴露。
3. 定期轮换：模型 API Key、`credentials.json` 中的登录态、`auth.json` 中的密码。
4. 不要把 `config.json`、`credentials.json`、`auth.json`、`logs/`、`history/`、`workspace/` 提交到任何仓库或分享给他人。
5. 提交代码前运行 `python scripts/scan_secrets.py .`。

## 报告安全问题

如果你发现本项目自身的安全缺陷（例如未授权访问、路径穿越绕过、凭据泄露、命令注入等），请**不要**公开提交 issue，改用私下渠道联系维护者：

- 邮箱：`SEC@hmis25565.cyou`（发布前请填真实地址，或改用仓库的私密安全报告功能）

请在报告中包含：影响版本、复现步骤、影响范围、建议修复方式。我们会在确认后于 `CHANGELOG.md` 中致谢。

## 范围外

- 使用本项目对第三方目标进行未授权测试，不属于本项目的安全问题；
- 内嵌语料中公开披露的历史漏洞报告与示例数据；
- 依赖库自身的缺陷（请报告给对应上游项目）。
