# src-hunter 参考语料（上游归属说明）

本目录内容来自开源项目 **src-hunter**：

- 上游仓库：https://github.com/MyuriKanao/src-hunter-skill
- 许可：MIT License，Copyright (c) 2026 MyuriKanao
- 许可全文：同目录 `LICENSE-src-hunter`

上游的安装方式（Claude Code skill marketplace / git clone）与本项目的 `src_hunter` 技能并不冲突：本项目只是把上游的 `references/` 语料作为本地知识库读取（路径由 `config.json` 的 `src_hunter.references_path` 指定，默认即本目录），方法论与 playbook 内容著作权归上游作者。

## 目录说明

```text
methodology/    五阶段流程、攻击优先级、绕过工具集、证据规则
playbooks/      每类漏洞一个文件（19 类），含真实案例与 payload
industry/       银行/金融、电信/ISP 等垂直场景 playbook
dictionaries/   国产组件指纹、默认凭据
templates/      CVSS 4.0 报告模板
h1-reports/     HackerOne 已披露报告语料（by-weakness 分组 + raw 原始数据）
payloader/      结构化 payload、WAF/EDR 绕过步骤、工具命令
tools/          MCP 工具索引
```

## 使用提示

- 语料中的域名、邮箱、手机号、令牌等均为示例值或公开披露内容，不是可用凭证。
- 请勿把语料内容当作对特定目标自动化攻击的授权依据；授权必须来自目标所有者。

## 本项目对语料的改动

未改动任何报告结构或正文叙述，仅有两处改动：

1. 新增本说明与 `LICENSE-src-hunter`（原上游放在仓库根目录）。
2. **令牌脱敏**：公开披露报告中残留的历史令牌已替换为 `"<REDACTED>"`，包括：npm `_authToken`、AWS 临时凭据 JSON 中的 `AccessKeyId` / `SecretAccessKey` / `Token`、Salesforce 会话 `!AQ…`、Facebook Access Token、Google API Key、GitHub 令牌，以及 PEM 私钥块（保留 `-----BEGIN/END … PRIVATE KEY-----` 头尾，仅替换块体）。原因是 GitHub push protection 会把这些字符串判定为真实密钥并拒绝推送。

被替换的字符串均为上游语料中的历史示例或已失效凭据，不影响 playbook 的可读性与方法论价值；如果你需要完整原始数据，请直接取上游仓库对应版本。

