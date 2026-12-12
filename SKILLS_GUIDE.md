# 🧠 AI Agent 技能使用守则

> 版本: 3.1 | 最后更新: 2026-06 | 用途: 快速适应新对话环境

---

## 📌 核心原则

1. **优先使用专用技能** — 每个技能都有专门用途，不要用通用技能替代专用技能
   - **最高优先级触发词**：当用户提到以下关键词时，优先调用 `src_hunter`：
     - src挖洞 / src漏洞挖掘 / bug bounty / 众测 / hackerone / 漏洞赏金
     - 如何挖 / 怎么测 / 怎么打 + 目标
     - WAF绕过 / 任意账号 / 密码重置 / 未授权访问 / 默认凭据
     - 渗透测试 + 目标
2. **善用组合技能** — 复杂任务可以分步调用多个技能串联完成
3. **注意安全边界** — 命令执行、文件操作等技能有安全限制，需遵循参数规范
4. **凭证统一管理** — 登录类操作统一使用 `credential_manage`，避免重复登录
5. **文档与技能同步** — 技能更新后需同步更新本守则，确保信息一致

---

## 🔧 技能速查表

### 1️⃣ 信息收集类

| 技能 | 调用场景 | 关键参数 | 注意事项 |
|------|---------|---------|---------|
| `asset_scan` | 资产摸底、子域名发现、CNAME 接管检测、页面爬取 | `target` (域名/URL, 必填), `custom_subdomains` (自定义子域名列表), `probe_ports` (探测端口, 默认true), `check_takeover` (检测CNAME接管, 默认true), `crawl_depth` (爬取深度0-2, 默认2) | ① 耗时30s-2min；② 自动探测DNS+HTTP；③ 深度2时自动去重 |
| `info_gather_v2` | Web指纹、API文档、泄露检测、证书透明度、WHOIS | `target` (域名/URL, 必填), `module` (模块: all/fingerprint/api/graphql/leak/cloud/crtsh/whois, 默认all) | ① 每种检测仅1-2次请求；② 可单独指定模块；③ crtsh可发现隐藏子域名 |
| `web_fetch` | 获取网页纯文本内容 | `url` (必填), `max_length` (最大字符数, 默认3000), `timeout` (超时秒数, 默认10) | ① 只返回纯文本；② 不要用于JS审计（用js_audit） |
| `web_search` | 搜索互联网信息 | `query` (搜索词, 必填), `max_results` (最大结果数, 默认8) | ① 无需API Key；② 返回标题+链接+摘要 |
| `js_audit` | JS文件安全审计，检测信息泄露 | `url` (JS或网页URL, 必填), `page_mode` (整页模式, 默认false), `max_js` (最多分析JS数, 默认10), `domain_filter` (域名过滤), `report_format` (full/summary/json, 默认full) | ① 支持12类敏感信息检测；② page_mode=True自动提取页面所有JS；③ 结果按严重程度分级 |

### 2️⃣ 安全审计类

| 技能 | 调用场景 | 关键参数 | 注意事项 |
|------|---------|---------|---------|
| `vuln_point_detect` | 精准发现攻击入口点（URL参数、POST Body、请求头、API端点、动态路径、认证授权） | `target` (目标URL或域名, 必填), `depth` (爬取深度0-2, 默认1), `include_headers` (检测请求头, 默认true), `include_api` (提取JS中API端点, 默认true), `output_format` (json/table/summary, 默认summary) | ① **仅探测不攻击**；② 自动推断风险类型和等级；③ 需要aiohttp库 |
| `exploit_verify` | 最小化漏洞验证：XSS/SQLi/SSRF/路径遍历/文件上传 | `url` (含参数的URL, 必填), `param` (参数名, 必填), `method` (GET/POST, 默认GET), `vuln_type` (xss/sqli/ssrf/path_traversal/file_upload/auto, 默认auto), `encoding` (WAF绕过编码), `file_param` (文件上传参数名) | ① 每种仅10-15个探针；② 支持多种数据库和操作系统；③ encoding支持多种WAF绕过 |
| `auth_test` | 凭证与认证安全测试（最小化） | `target` (登录URL/JWT/OAuth URL, 必填), `test_type` (default_pwd/jwt/oauth/session, 必填), `username_param` (用户名参数名), `password_param` (密码参数名), `success_indicator` (成功特征) | ① 仅5组常见默认密码，不暴力破解；② jwt解析算法和声明；③ oauth检查redirect_uri/state/PKCE |
| `http_fuzz` | 目录扫描、参数模糊测试 | `target_url` (目标URL, 必填), `dictionary_path` (字典文件路径, 必填), `param_name` (参数名, 可选), `method` (GET/POST, 默认GET) | ① 需准备字典文件；② 自动过滤404/403/400；③ param_name为空时执行目录模糊测试 |
| `ws_test` | WebSocket安全测试（最小化） | `ws_url` (WebSocket地址, 必填), `test_type` (all/connectivity/injection/auth, 默认all), `test_message` (自定义消息), `timeout` (超时秒数, 默认5) | ① 不进行大规模fuzz；② connectivity验证可达性；③ injection检测消息回显风险 |

### 3️⃣ 系统操作类

| 技能 | 调用场景 | 关键参数 | 注意事项 |
|------|---------|---------|---------|
| `run_command` | 执行系统命令 | `command` (命令, 必填), `timeout` (超时秒数, 默认30), `work_dir` (工作目录, 可选) | ① **有安全拦截**：禁止rm -rf、shutdown、sudo、mkfs等；② 支持管道和重定向 |
| `run_python` | 执行Python代码片段 | `code` (Python代码, 必填), `timeout` (超时秒数, 默认15) | ① 用于数据处理、计算、文本分析；② 有安全检查，禁止系统调用 |
| `calculator` | 数学表达式计算 | `expression` (表达式, 必填), `precision` (小数精度, 默认4) | 支持+, -, *, /, **, %；安全沙箱执行 |
| `get_time` | 获取当前日期时间 | `format` (full/date/time/timestamp, 默认full), `timezone` (时区, 如Asia/Shanghai) | 精确到秒；不传timezone则使用系统默认时区 |

### 4️⃣ 文件操作类

| 技能 | 调用场景 | 关键参数 | 注意事项 |
|------|---------|---------|---------|
| `read_file` | 读取文件内容 | `file_path` (必填), `encoding` (默认utf-8) | 支持绝对路径和相对路径 |
| `write_file` | 写入/覆盖文件 | `file_path` (必填), `content` (必填), `encoding` (默认utf-8) | **会覆盖已有内容**，使用前建议先read_file确认 |
| `append_file` | 追加内容到文件末尾 | `file_path` (必填), `content` (必填), `encoding` (默认utf-8) | 不会覆盖已有内容，适合日志和增量写入 |
| `list_directory` | 列出目录内容 | `dir_path` (必填), `pattern` (通配符模式, 可选) | 支持*.py、*.txt等模式过滤 |
| `delete_file` | 删除文件或空目录 | `path` (必填), `recursive` (递归删除, 默认false) | 非空目录需要recursive=True；谨慎使用 |

### 5️⃣ 登录认证类

| 技能 | 调用场景 | 关键参数 | 注意事项 |
|------|---------|---------|---------|
| `api_login` | API接口登录获取Token/Cookie | `url` (登录API, 必填), `username` (必填), `password` (必填), `platform` (平台名称), `token_field` (Token字段路径), `extra_fields` (额外字段JSON), `content_type` (json/form, 默认json), `save_credential` (保存凭证, 默认true) | ① 自动检测Token字段；② 自动加密保存凭证 |
| `browser_login` | 需要人机验证的网站登录 | `url` (登录页URL, 必填), `phone` (手机号/用户名, 必填), `platform` (平台名称), `phone_selector` (CSS选择器, 自动检测), `port` (监控端口, 默认18888) | ① 自动填入手机号；② **需用户手动完成验证**；③ 自动检测登录成功 |
| `auth_request` | 使用已保存凭证访问需认证的API | `url` (API地址, 必填), `platform` (平台名称, 必填), `account` (账号, 可选), `method` (GET/POST/PUT/DELETE, 默认GET), `body` (请求体JSON), `params` (URL参数JSON) | ① 必须先用api_login或browser_login保存凭证；② 自动携带Token或Cookie |
| `credential_manage` | 管理已保存的登录凭证 | `action` (list/detail/delete/delete_platform/refresh, 必填), `platform` (平台名称), `account` (账号) | ① 凭证加密保存；② list列出所有平台；③ refresh清除过期凭证 |

### 6️⃣ 并行任务类

| 技能 | 调用场景 | 关键参数 | 注意事项 |
|------|---------|---------|---------|
| `parallel_task` | 并行执行多个独立任务 | `tasks` (任务列表, 必填), `strategy` (parallel_all/parallel_batch/sequential_fallback, 默认parallel_all), `max_concurrency` (最大并发数, 默认5), `rollback_on_failure` (失败回退, 默认false) | ① 每个任务独立配置skill和args；② 适合批量扫描、并发审计；③ 扫描类无需回退，写文件类建议开启 |

### 7️⃣ 文档管理类

| 技能 | 调用场景 | 关键参数 | 注意事项 |
|------|---------|---------|---------|
| `read_skills_guide` | 查看技能使用守则 | `section` (按关键词查看特定章节, 可选), `max_length` (最大字符数, 默认4000) | ① 新对话建议先调用；② 支持按关键词筛选 |
| `update_skills_guide` | 更新技能使用守则 | `content` (更新内容, 必填), `mode` (append/replace_section/rewrite, 默认append), `section_title` (章节标题, replace_section时需要), `reason` (更新原因, 可选) | ① append追加到末尾；② replace_section替换指定章节；③ rewrite完全重写 |

### 8️⃣ MCP客户端类（Model Context Protocol）

| 技能 | 调用场景 | 关键参数 | 注意事项 |
|------|---------|---------|---------|
| `mcp_connect` | 连接并注册 MCP 服务器，支持 stdio 和 SSE 传输 | `server_name` (标识名, 必填), `transport` (stdio/sse, 默认stdio), `command` (启动命令), `args` (命令参数数组), `url` (SSE远程地址), `env` (环境变量), `save` (持久化, 默认true) | ① stdio 通过本地进程启动（如 npx/uvx/python）；② SSE 连接远程 URL；③ save=true 时写入 mcp_servers.json，重启自动重连 |
| `mcp_disconnect` | 断开已连接服务器，保留配置 | `server_name` (必填) | 不断开 mcp_servers.json 中的配置条目 |
| `mcp_remove_server` | 删除服务器配置并断开连接 | `server_name` (必填) | 从 mcp_servers.json 移除 + 断开连接 |
| `mcp_list_servers` | 查看所有已配置的 MCP 服务器及状态 | 无 | 显示连接状态、传输方式、工具数量 |
| `mcp_list_tools` | 查看已连接服务器上的可用工具及参数 | `server_name` (必填) | 需先 mcp_connect；返回工具名、描述、参数 schema |
| `mcp_call_tool` | 调用已连接服务器上的工具 | `server_name` (必填), `tool_name` (必填), `arguments` (JSON字符串, 默认"{}") | arguments 为 JSON 对象字符串；结果超过10000字符自动截断 |

### 9️⃣ SRC漏洞挖掘类

| 技能 | 调用场景 | 关键参数 | 注意事项 |
|------|---------|---------|---------|
| `src_hunter` | SRC/众测/Bug bounty 漏洞挖掘工作流，5阶段方法论（intake→recon→enum→hunt→report） | `action` (操作类型, 必填), `target` (目标URL/域名), `playbook` (playbook类型), `phase` (工作流阶段) | ① **最高优先级**：用户提到"src挖洞/bug bounty/众测/WAF绕过"时优先调用；② 支持19类攻击playbook；③ 工作流状态持久化 |

**src_hunter action 参数说明：**

| action | 功能 | 必填参数 | 可选参数 |
|--------|------|---------|---------|
| `start_workflow` | 启动工作流（Phase 1 intake） | `target` | - |
| `update_intake` | 更新intake信息 | `target` | `in_scope`, `out_of_scope`, `rules`, `timebox` |
| `update_recon` | 更新recon资产信息 | `target` | `assets` (JSON), `subdomains`, `ports`, `services`, `technologies` |
| `advance_phase` | 进入下一阶段 | `target` | `phase` (指定目标阶段) |
| `get_status` | 获取当前状态 | - | `target` (不传则列出所有目标) |
| `query_playbook` | 查询playbook内容 | `playbook` | - |
| `query_payload` | 查询特定payload | `vuln_type` 或 `query` | - |
| `query_bypass` | 查询WAF/EDR绕过技巧 | - | `query` (过滤关键词) |
| `query_fingerprint` | 查询国产组件指纹 | - | `query` (组件名) |
| `query_credentials` | 查询默认凭据 | - | `query` (组件名) |
| `query_h1_case` | 查询HackerOne真实案例 | `query` 或 `vuln_type` | - |
| `list_playbooks` | 列出所有可用playbook | - | - |

**playbook 可选值（19类）：**
`sqli` / `xss` / `rce` / `ssrf` / `idor` / `csrf` / `logic` / `unauth` / `info` / `disclosure` / `path` / `traversal` / `lfi` / `upload` / `ssti` / `xxe` / `deserial` / `oauth` / `jwt` / `saml` / `api` / `rest` / `graphql` / `smuggle` / `race` / `dos` / `mobile` / `android` / `ios` / `llm` / `prompt` / `intranet` / `postexp`

---

## 🎯 常见任务技能组合

### 场景 1: 网站安全审计（完整版）
```
step1: asset_scan(target="example.com")                                    → 发现子域名、端口、CNAME接管
step2: info_gather_v2(target="https://example.com", module="all")          → Web指纹、API文档、泄露检测
step3: js_audit(url="https://example.com", page_mode=true)                 → 审计JS泄露
step4: vuln_point_detect(target="https://example.com", depth=2)            → 探测高危漏洞入口点
step5: exploit_verify(url="https://example.com/search?q=test", param="q")  → 验证发现的漏洞
```

### 场景 2: 快速信息收集
```
step1: web_search(query="目标关键词")                                       → 搜索目标信息
step2: web_fetch(url=搜索结果链接)                                          → 获取详细信息
step3: asset_scan(target="域名")                                           → 资产探测
step4: info_gather_v2(target="域名", module="whois")                       → 域名注册信息
```

### 场景 3: 登录后操作
```
step1: api_login(url="登录API", username="...", password="...", platform="我的平台")
step2: credential_manage(action="list")                                    → 确认凭证已保存
step3: auth_request(url="需要认证的API", platform="我的平台")               → 访问需认证接口
```

### 场景 4: 批量扫描多个目标
```
parallel_task(tasks=[
  {name: "扫描目标A", skill: "asset_scan", args: {"target": "a.com"}},
  {name: "扫描目标B", skill: "asset_scan", args: {"target": "b.com"}},
  {name: "审计目标C", skill: "js_audit", args: {"url": "https://c.com", "page_mode": true}}
])
```

### 场景 5: 数据整理与报告生成
```
step1: read_file(file_path="原始数据.txt")                                  → 读取原始数据
step2: run_python(code="处理分析代码")                                      → 数据清洗分析
step3: write_file(file_path="报告.md", content="...")                      → 生成报告文件
```

### 场景 6: 攻击面深度梳理
```
step1: vuln_point_detect(target="https://example.com", depth=1, output_format="summary")  → 快速概览
step2: vuln_point_detect(target="https://example.com", depth=2, include_api=true, output_format="json")  → 深入探测
step3: exploit_verify(url="发现的入口URL", param="参数名", vuln_type="sqli")  → 验证漏洞
```

### 场景 7: SRC/众测漏洞挖掘（完整版）
```
step1: src_hunter(action="start_workflow", target="https://example.com")                  → 启动工作流，获取checkpoint要求
step2: src_hunter(action="update_intake", target="...", 
       in_scope=["*.example.com"], timebox="6h")                                           → 更新scope和时间盒
step3: src_hunter(action="advance_phase", target="...")                                    → 进入Phase 2 Recon
step4: info_gather_v2(target="https://example.com", module="all")                          → 被动信息收集（禁止主动发包）
step5: src_hunter(action="update_recon", target="...", 
       subdomains=["api.example.com", "admin.example.com"])                                 → 保存recon资产信息
step6: src_hunter(action="advance_phase", target="...")                                    → 进入Phase 3 Enum
step7: asset_scan(target="example.com")                                                    → 主动资产探测
step8: src_hunter(action="advance_phase", target="...")                                    → 进入Phase 4 Hunt
step9: src_hunter(action="query_playbook", playbook="sqli")                                → 查询SQLi playbook和payload
step10: exploit_verify(url="...", param="id", vuln_type="sqli")                            → 验证漏洞
step11: src_hunter(action="advance_phase", target="...")                                   → 进入Phase 5 Report
```

### 场景 8: MCP工具集成（外部能力扩展）
```
step1: mcp_connect(server_name="github", transport="stdio", command="npx", args=["@modelcontextprotocol/server-github"])
       → 连接GitHub MCP服务器，自动获取可用工具列表
step2: mcp_list_tools(server_name="github")                                     → 查看具体工具说明和参数
step3: mcp_call_tool(server_name="github", tool_name="search_repos",
       arguments='{"q": "opencode"}')                                            → 调用GitHub搜索仓库
step4: mcp_disconnect(server_name="github")                                     → 断开连接（配置保留）
step5: mcp_remove_server(server_name="github")                                  → 删除配置并断开
```

### 场景 9: 快速查询漏洞playbook和payload
```
src_hunter(action="list_playbooks")                                                        → 列出所有可用playbook
src_hunter(action="query_playbook", playbook="xss")                                        → 查询XSS playbook和payload
src_hunter(action="query_bypass", query="waf")                                             → 查询WAF绕过技巧
src_hunter(action="query_fingerprint", query="seeyon")                                     → 查询致远OA指纹
src_hunter(action="query_credentials", query="hikvision")                                  → 查询海康默认凭据
src_hunter(action="query_h1_case", vuln_type="ssrf")                                       → 查询SSRF相关H1案例
```

---

## ⚠️ 安全注意事项

1. **敏感信息保护**：不要将真实密码/Token写入对话历史，使用api_login安全保存
2. **命令安全**：run_command有内置拦截名单，但仍需谨慎使用
3. **文件操作**：write_file会覆盖已有文件，使用前先read_file确认
4. **并发控制**：parallel_task注意设置合理的max_concurrency
5. **超时处理**：asset_scan（可能2min+）和http_fuzz可能耗时较长
6. **凭证管理**：登录凭证加密保存，通过credential_manage统一管理
7. **漏洞验证**：exploit_verify仅做存在性验证，不深入利用
8. **SRC Hunter 红线**：
   - **样本控制**：SQLi探测到库名/版本即可，不要dump数据；IDOR拉数据1-3条样本就够
   - **测试账号自演**：越权、密码重置、JWT伪造等用自己注册的两个号互测，**不碰陌生人的账号**
   - **只读不写**：拿到RCE只跑 `id` / `whoami` / `uname -a`；Redis/Mongo默认未授权只 `info` / `ping`
   - **不做副作用动作**：不真发短信、不真扣款、不真发邮件、不真退款
   - **没抓包就没发现**：所有断言都要有HTTP包/截图/视频，不要凭"应该"提交
   - **出scope立即停**：任何时候发现要测的资产不在已确认的in-scope列表 → 立即停手
   - **不留物**：webshell、heapdump、备份、dump出来的源码 — 本地保存，报告后立即删除

---



---

## 🔄 版本历史

| 版本 | 更新日期 | 更新内容 |
|------|---------|---------|
| 3.2 | 2026-07 | 新增MCP客户端技能组（mcp_connect/mcp_disconnect/mcp_remove_server/mcp_list_servers/mcp_list_tools/mcp_call_tool）、持久化配置、场景8 MCP工具集成 |
| 3.1 | 2026-06 | 新增src_hunter技能（SRC/众测/Bug bounty漏洞挖掘工作流）、触发词优先级说明、安全红线 |
| 3.0 | 2025-07 | 完全重写，优化结构、修复重复章节、统一格式、补充parallel_task说明 |
| 2.0 | 2025-07 | 初始版本 |

---
