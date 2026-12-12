# AI Red-Team Web

面向安全测试的 AI Agent 框架：把「技能（Skill）」当作工具交给大模型调度，支持本地桌面 GUI 与 Web 两种界面，内置资产侦察、信息收集、漏洞验证、凭证管理、SRC 挖洞工作流等能力。

> ⚠️ **仅限授权测试**：本项目会执行系统命令、读写文件、发起网络请求。只能在你自己拥有、或已获得明确书面授权的目标上使用。详见 [SECURITY.md](SECURITY.md) 与文末「授权与合规」。

---

## 写在前面：为什么开源这个项目

这是我暑假期间借助 DeepSeek 边学边写的一个 AI 红队框架，也是我第一次真正涉足红队工具开发。

设计上只坚持了一条原则：**功能即插件**。想让 Agent 会什么，就往 `skills/` 里丢一个技能文件；框架本身只负责把技能暴露成大模型可调用的工具，其余全部交给插件。核心不预设「该有哪些能力」，能力是可以长出来的。

实战效果说不上亮眼：完整跑通过一次企业 SRC 赏金任务，另外做过几次 JS 逆向与接口分析类测试。作为第一个作品，我认为成果还不错——它至少证明了一件事：一个愿意先拆解目标、再挑工具、并且会回头校验结果准确性的 Agent，确实能替人省掉相当一部分重复劳动。

短板我也清楚：技能之间的编排仍依赖提示词自觉，长链路任务的稳定性有起伏，报告质量最终取决于模型本身。这些都欢迎在 issue 里一起拆解、一起改。

还有一条是我更想强调的设计理念：**人是主体，AI 是辅助**。人负责想清楚测试方案、判断哪里值得深挖、确认结果能不能复现，AI 负责把脏活累活执行完。这和当下流行的「交给 AI 全自动化测试」是两个方向——后者会有漏扫和误报，也绕开了人真正理解目标的过程；我始终认为，学习网络安全的意义有一半就在这个过程中，而不在一份自动生成的报告里。

选择开源，是因为这个项目从头到尾都站在别人的开源之上——src-hunter 的语料、各种工具的公开文档、以及无数踩过的坑。接下来我会把目前自用的 MCP 工具箱也开源出来。

互联网最初的使命是开源、共创、共享。我愿意继续践行它。

如果它帮你省下几个小时，或者启发你写下第一个技能，那这个项目就已经值得了。

---

## 特性

- **技能驱动**：`skills/*.py` 中的技能被自动发现并注册为大模型可调用的工具，新增技能只需继承 `framework.skill_base.BaseSkill`。
- **双界面**：
  - Web GUI（Flask）：对话、流式输出、会话管理、技能调用可视化、workspace 文件浏览与编辑。
  - 桌面 GUI（tkinter）：多窗格界面、Markdown 渲染、并行任务监控窗口。
- **工作区沙箱（demo_mode）**：开启后文件读写被限制在 `workspace/<session_id>/` 内，拒绝路径穿越。
- **并行任务**：`parallel_task` 技能可把多个独立技能调用并发执行，带重试与进度上报。
- **凭证管理**：`credential_manage` / `api_login` / `browser_login` 统一管理各平台登录态，保存到本地 `credentials.json`。
- **SRC 挖洞工作流**：`src_hunter` 技能实现 intake → recon → enum → hunt → report 五阶段流程，内置 playbook、payload、指纹库与 HackerOne 公开报告语料。

## 目录结构

```text
ai-red-team-web-oss/
├── main.py              # 入口：桌面 GUI
├── run_web.py           # 入口：Web GUI
├── gui.py               # tkinter 多窗格界面
├── config.py            # 配置加载（config.json / 环境变量）
├── config.example.json  # 配置模板
├── auth.example.json    # Web 登录用户模板
├── ssh_client.py        # 轻量 SSH/SCP 封装
├── framework/           # Agent 核心：agent / conversation / memory / skill_base / credential_manager
├── skills/              # 技能实现（自动发现）
│   └── lib/             # 技能共用库 + src-hunter 参考语料
├── web_app/             # Flask 服务、模板、静态资源
├── basefuzz/            # 子域名字典、API 路径字典
├── workflows/           # 提示词工作流（信息收集 / 红队人格 / 综合流程）
├── SKILLS_GUIDE.md      # 技能使用守则（大模型读取的技能说明书）
├── ARL_API_Endpoints.md # 资产灯塔（ARL）API 端点清单
└── scripts/scan_secrets.py  # 发布前密钥/隐私扫描
```

## 快速开始

要求 Python 3.9+（本机在 3.14 上验证）。

```bash
git clone <你的仓库地址> ai-red-team-web-oss
cd ai-red-team-web-oss

python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux/macOS
source .venv/bin/activate

pip install -r requirements.txt
```

### 1. 配置模型

首次启动会自动从 `config.example.json` 生成 `config.json`，编辑它填入你的 API Key：

```json
{
  "openai": {
    "api_key": "sk-your-api-key",
    "base_url": "https://api.openai.com/v1",
    "model": "gpt-4o",
    "verify_ssl": true
  }
}
```

任何兼容 OpenAI Chat Completions 的服务都可以（本地 vLLM、Ollama、各类中转网关等），改 `base_url` 与 `model` 即可。对接自签名证书的内网网关时，才把 `verify_ssl` 设为 `false`。

### 2. 启动

```bash
python run_web.py                  # Web GUI，默认 http://127.0.0.1:5000
python run_web.py --host 0.0.0.0   # 局域网访问（先读安全说明！）
python run_web.py --port 8080      # 自定义端口
python main.py                     # 桌面 GUI（tkinter）
python main.py -q "帮我梳理 example.com 的资产"   # 终端单次问答
```

Web 登录：账号 `admin`。密码来源优先级为 `WEB_PASSWORD` 环境变量 > `auth.json` > **首次启动时自动生成的随机密码**（只在启动横幅打印一次，同时以 sha256 哈希写入 `auth.json`）。

```bash
# 推荐：用环境变量下发密码，重启后依然生效
WEB_PASSWORD='your-strong-password' python run_web.py
```

修改密码：编辑 `auth.json`，值支持 `sha256:<hex>` 哈希或明文（明文会告警）。

### 3. 配置项说明

| 字段 | 说明 |
|---|---|
| `openai.api_key` / `base_url` / `model` | 模型接入信息；可用环境变量 `OPENAI_API_KEY` / `OPENAI_BASE_URL` / `OPENAI_MODEL` 覆盖 |
| `openai.verify_ssl` | 是否校验 API 端点 TLS 证书，默认 `true`；`OPENAI_VERIFY_SSL=false` 可覆盖 |
| `agent.system_prompt` | Agent 基础提示词 |
| `agent.demo_mode` | `true` 时文件操作限制在 `workspace/<session>/`，默认开启 |
| `agent.workspace_base_files` | 新会话创建时复制到 workspace 的基础文件 |
| `conversation.save_dir` | 会话历史目录（默认 `history`） |
| `memory.*` | 长对话压缩相关参数 |
| `parallel.*` | 并行技能的最大并发、重试、超时 |
| `oob.*` | 带外（OOB）测试服务端口与域名 |
| `src_hunter.*` | SRC 工作流状态库与参考资料路径 |

其余环境变量：`FLASK_SECRET_KEY`（Flask 会话签名密钥，缺省自动生成并写入 `.flask_secret`）、`AGENT_SYSTEM_PROMPT`、`AGENT_NAME`、`HISTORY_SAVE_DIR`、`MEMORY_ENABLED`。

## 技能

技能清单与参数说明见 [SKILLS_GUIDE.md](SKILLS_GUIDE.md)，大致分为：

| 类别 | 技能 |
|---|---|
| 信息收集 | `asset_scan`、`info_gather_v2`、`osint_collect`、`js_audit`、`web_fetch`、`web_search` |
| 漏洞测试 | `vuln_point_detect`、`exploit_verify`、`auth_test`、`api_unauth`、`idor_checker`、`http_fuzz`、`ws_test`、`race_test` |
| 认证与凭证 | `api_login`、`browser_login`、`auth_request`、`credential_manage` |
| 工作流 | `src_hunter`、`parallel_task`、`update_skills_guide` |
| 系统与文件 | `run_command`、`run_python`、`file_skill` 系列（读写/追加/列目录/删除） |

自定义技能：在 `skills/` 下新建模块，定义继承 `BaseSkill` 的类并实现 `name` / `description` / `parameters` / `execute`，启动时会自动发现。

## 安全说明（务必阅读）

- 默认只监听 `127.0.0.1`。非回环监听时程序会打印警告：Web 界面可调用**本地命令执行与文件读写**技能，等同于把主机控制权暴露给能访问该端口的人。如需远程访问，请置于反向代理 + 认证 + 网络白名单之后。
- `agent.demo_mode` 默认开启，所有文件操作被约束在 `workspace/` 内。
- 关闭 `demo_mode` 后，技能可以读写任意路径，请只在隔离环境中这么做。
- `credentials.json`、`auth.json`、`config.json`、`.flask_secret`、`logs/`、`history/`、`workspace/` 均已在 `.gitignore` 中，**不要提交**。
- 发布或分享代码前，跑一遍 `python scripts/scan_secrets.py .`。

## 第三方组件与数据

- 内嵌的 `src-hunter` 参考语料（playbooks / payloader / 指纹库 / HackerOne 公开报告）来自 [MyuriKanao/src-hunter-skill](https://github.com/MyuriKanao/src-hunter-skill)，MIT 协议，归属声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 和 `skills/lib/src_hunter_references/LICENSE-src-hunter`。
- 语料中的示例域名、邮箱、令牌均为公开文档中的示例或公开披露内容，**不是**可用的真实凭证。

## 授权与合规

本项目是安全测试**工具**，不提供任何目标、不代为获取授权。使用即表示你承诺：

1. 仅在自有资产，或目标已明确书面授权 / 公开测试范围（SRC、众测、Bug Bounty 政策）内使用；
2. 遵守目标的安全测试政策与所在地法律法规；
3. 不用于未授权入侵、数据窃取、破坏或任何非法用途；
4. 自行承担使用后果。

作者与贡献者不对任何滥用行为及由此产生的后果负责。

## 许可

本项目以 **GNU General Public License v3.0** 发布，全文见 [LICENSE](LICENSE)。
内嵌的 src-hunter 语料仍按其原始 MIT 协议授权（两者兼容）。

## 贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。安全问题请按 [SECURITY.md](SECURITY.md) 私下报告。
