# 第三方组件与数据 / Third-Party Notices

本项目（GPL-3.0）包含或依赖以下第三方作品，其原始许可与归属如下。

## 1. src-hunter 参考语料

- 位置：`skills/lib/src_hunter_references/`
- 上游：https://github.com/MyuriKanao/src-hunter-skill
- 许可：MIT License，Copyright (c) 2026 MyuriKanao
- 全文：`skills/lib/src_hunter_references/LICENSE-src-hunter`
- 内容：SRC / 众测 / Bug Bounty 五阶段方法论、19 类攻击 playbook、结构化 payload、WAF/EDR 绕过变体、国产组件指纹与默认凭据、HackerOne 已披露报告语料。

> MIT 与 GPL-3.0 兼容。上游对本项目不提供任何担保；语料仅用于授权测试与学习。

### 署名中所涉数据来源

- HackerOne 公开披露报告（hacktivity / disclosed reports），由上游项目整理为 Markdown。
- WooYun 历史案例统计残余。
- 各类公开漏洞公告（CVE / 厂商 advisory / GitHub Security Advisory）。

**注意**：语料中的域名、邮箱、手机号、Cookie、JWT、账号密码等，绝大多数为上游整理的**示例值**（如 `target.com`、`example.com`、`admin@test.com`）或**公开披露报告中已失效的历史数据**。其中残留的令牌字面量（npm `_authToken`、AWS 临时凭据、Salesforce 会话等）已在本地替换为 `"<REDACTED>"`，以满足 GitHub push protection 的要求——报告正文与方法论未作改动。它们不构成本项目可用的真实凭证，也不代表本项目对其有效性作任何声明。若你发现其中包含应当移除的个人数据，请提 issue 或按 `SECURITY.md` 联系。

## 2. Python 依赖

见 `requirements.txt`，均为各自上游许可：

| 依赖 | 许可 |
|---|---|
| openai (openai-python) | Apache-2.0 |
| aiohttp | Apache-2.0 |
| httpx | BSD-3-Clause |
| requests | Apache-2.0 |
| charset_normalizer | MIT |
| dnspython | ISC |
| flask | BSD-3-Clause |
| selenium | Apache-2.0 |
| mcp (Python SDK) | MIT |

请以各依赖仓库中随附的 LICENSE 为准。

## 3. 字典文件

`basefuzz/` 下的子域名字典与 API 路径字典为通用安全测试字典，由本项目维护；如其中某部分来自其他公开字典项目，请在使用前自行核对上游许可并在本文件补充归属。

## 4. ARL（资产灯塔）接口文档

`ARL_API_Endpoints.md` 仅整理第三方开源资产侦察系统 ARL 的 HTTP API 端点路径，用于自动化对接参考，不包含其源码。ARL 的著作权归其上游作者所有。
