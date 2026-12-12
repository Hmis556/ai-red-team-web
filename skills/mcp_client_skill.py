"""
MCP 客户端技能 - 连接 MCP 服务器并使用其工具
支持 stdio（本地进程）和 SSE（远程 URL）两种传输方式
配置持久化到 mcp_servers.json，重启后自动恢复连接
"""
import json
import logging
from pathlib import Path
from typing import Optional

from framework.skill_base import BaseSkill, SkillResult

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# MCP SDK 懒导入（避免未安装时全模块报错）
# ---------------------------------------------------------------------------

_mcp = None


def _import_mcp():
    global _mcp
    if _mcp is not None:
        return _mcp
    try:
        import mcp.client.stdio as _stdio
        import mcp.client.sse as _sse

        from mcp import ClientSession
        try:
            from mcp import StdioServerParameters
        except ImportError:
            from mcp.client.stdio import StdioServerParameters

        _mcp = {
            "stdio_client": _stdio.stdio_client,
            "sse_client": _sse.sse_client,
            "ClientSession": ClientSession,
            "StdioServerParameters": StdioServerParameters,
        }
        return _mcp
    except ImportError:
        raise ImportError("MCP SDK 未安装，请执行: pip install mcp")


# ---------------------------------------------------------------------------
# 持久化配置管理
# ---------------------------------------------------------------------------

MCP_SERVERS_PATH = Path(__file__).resolve().parent.parent / "mcp_servers.json"


def _load_server_configs() -> list:
    if not MCP_SERVERS_PATH.exists():
        return []
    try:
        with open(MCP_SERVERS_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError) as e:
        logger.error("读取 mcp_servers.json 失败: %s", e)
        return []


def _save_server_configs(servers: list) -> None:
    MCP_SERVERS_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(MCP_SERVERS_PATH, "w", encoding="utf-8") as f:
        json.dump(servers, f, indent=2, ensure_ascii=False)


def _find_config(name: str, servers: list = None) -> Optional[dict]:
    servers = _load_server_configs() if servers is None else servers
    for s in servers:
        if s.get("name") == name:
            return s
    return None


# ---------------------------------------------------------------------------
# 连接管理
# ---------------------------------------------------------------------------

_connections: dict = {}  # name -> {"session": ..., "transport_ctx": ..., "tools": [...]}


async def _connect(config: dict) -> dict:
    mcp = _import_mcp()
    name = config["name"]
    transport = config.get("transport", "stdio")
    env = config.get("env") or None

    if transport == "sse":
        url = config.get("url", "")
        if not url:
            raise ValueError("SSE 传输需要提供 url")
        transport_ctx = mcp["sse_client"](url)
    else:
        params = mcp["StdioServerParameters"](
            command=config.get("command", "npx"),
            args=config.get("args", []),
            env=env,
        )
        transport_ctx = mcp["stdio_client"](params)

    read, write = await transport_ctx.__aenter__()
    session = mcp["ClientSession"](read, write)
    await session.__aenter__()
    await session.initialize()

    tools = []
    try:
        result = await session.list_tools()
        raw = getattr(result, "tools", result if isinstance(result, list) else [])
        for t in raw:
            tools.append({
                "name": t.name,
                "description": getattr(t, "description", "") or "",
                "inputSchema": getattr(t, "inputSchema", {}) or {},
            })
    except Exception as e:
        logger.warning("获取 %s 工具列表失败: %s", name, e)

    entry = {
        "session": session,
        "transport_ctx": transport_ctx,
        "tools": tools,
    }
    _connections[name] = entry
    return entry


async def _disconnect(name: str) -> None:
    entry = _connections.pop(name, None)
    if entry is None:
        return
    for key in ("session", "transport_ctx"):
        obj = entry.get(key)
        if obj is not None:
            try:
                await obj.__aexit__(None, None, None)
            except Exception:
                pass


async def _ensure_connected(name: str) -> dict:
    entry = _connections.get(name)
    if entry is not None:
        return entry
    config = _find_config(name)
    if config is None:
        raise ConnectionError(
            f"服务器 '{name}' 未配置。请先用 mcp_connect 连接。"
        )
    return await _connect(config)


# ---------------------------------------------------------------------------
# 技能：mcp_connect
# ---------------------------------------------------------------------------

class McpConnectSkill(BaseSkill):
    name = "mcp_connect"
    description = "连接一个 MCP 服务器，支持 stdio（本地命令）和 sse（远程 URL）两种传输方式"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": {
                        "server_name": {
                            "type": "string",
                            "description": "服务器标识名称，用于后续操作引用"
                        },
                        "transport": {
                            "type": "string",
                            "description": "传输方式：stdio（本地进程）或 sse（远程 URL）",
                            "enum": ["stdio", "sse"],
                        },
                        "command": {
                            "type": "string",
                            "description": "stdio 模式下的启动命令，如 npx / uvx / python"
                        },
                        "args": {
                            "type": "array",
                            "description": "命令参数列表，如 [\"-m\", \"mcp_server\"] 或 [\"@modelcontextprotocol/server-everything\"]",
                            "items": {"type": "string"},
                        },
                        "url": {
                            "type": "string",
                            "description": "SSE 模式下的服务器 URL（与 command/args 二选一）"
                        },
                        "env": {
                            "type": "object",
                            "description": "附加环境变量（可选），如 {\"API_KEY\": \"xxx\"}",
                        },
                        "save": {
                            "type": "boolean",
                            "description": "是否保存配置到 mcp_servers.json，重启后自动连接",
                        },
                    },
                    "required": ["server_name"],
                },
            },
        }

    async def execute(
        self,
        server_name: str,
        transport: str = "stdio",
        command: str = "npx",
        args: list = None,
        url: str = "",
        env: dict = None,
        save: bool = True,
    ) -> SkillResult:
        args = args or []
        env = env or {}

        if transport == "sse":
            if not url:
                return SkillResult.fail("SSE 传输需要提供 url 参数")
            config = {"name": server_name, "transport": "sse", "url": url, "env": env}
        else:
            config = {"name": server_name, "transport": "stdio", "command": command, "args": args, "env": env}

        if server_name in _connections:
            await _disconnect(server_name)

        try:
            conn = await _connect(config)
        except Exception as e:
            return SkillResult.fail(f"连接失败: {e}")

        if save:
            servers = _load_server_configs()
            for i, s in enumerate(servers):
                if s.get("name") == server_name:
                    servers[i] = config
                    break
            else:
                servers.append(config)
            _save_server_configs(servers)

        tools = conn.get("tools", [])
        lines = [f"  - {t['name']}: {t['description'][:80]}" if t.get("description") else f"  - {t['name']}" for t in tools]

        return SkillResult.ok(
            f"已连接 MCP 服务器 [{server_name}]（{transport}），可用 {len(tools)} 个工具\n" + "\n".join(lines)
            + ("\n配置已保存到 mcp_servers.json" if save else "")
        )


# ---------------------------------------------------------------------------
# 技能：mcp_disconnect
# ---------------------------------------------------------------------------

class McpDisconnectSkill(BaseSkill):
    name = "mcp_disconnect"
    description = "断开已连接的 MCP 服务器，不删除持久化配置"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": {
                        "server_name": {
                            "type": "string",
                            "description": "要断开的服务器名称",
                        }
                    },
                    "required": ["server_name"],
                },
            },
        }

    async def execute(self, server_name: str) -> SkillResult:
        if server_name not in _connections:
            return SkillResult.fail(f"服务器 [{server_name}] 当前未连接")
        await _disconnect(server_name)
        return SkillResult.ok(f"已断开服务器 [{server_name}]，配置已保留")


# ---------------------------------------------------------------------------
# 技能：mcp_remove_server
# ---------------------------------------------------------------------------

class McpRemoveServerSkill(BaseSkill):
    name = "mcp_remove_server"
    description = "从 mcp_servers.json 中删除一个 MCP 服务器配置并断开连接"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": {
                        "server_name": {
                            "type": "string",
                            "description": "要删除的服务器名称",
                        }
                    },
                    "required": ["server_name"],
                },
            },
        }

    async def execute(self, server_name: str) -> SkillResult:
        if server_name in _connections:
            await _disconnect(server_name)

        servers = _load_server_configs()
        filtered = [s for s in servers if s.get("name") != server_name]
        if len(filtered) == len(servers):
            return SkillResult.fail(f"未找到名为 [{server_name}] 的服务器配置")
        _save_server_configs(filtered)
        return SkillResult.ok(f"已删除服务器 [{server_name}] 的配置并断开连接")


# ---------------------------------------------------------------------------
# 技能：mcp_list_servers
# ---------------------------------------------------------------------------

class McpListServersSkill(BaseSkill):
    name = "mcp_list_servers"
    description = "列出所有已配置的 MCP 服务器及其连接状态和工具数量"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {"type": "object", "properties": {}},
            },
        }

    async def execute(self) -> SkillResult:
        servers = _load_server_configs()
        if not servers:
            return SkillResult.ok("暂无已配置的 MCP 服务器，使用 mcp_connect 添加。")

        lines = [f"已配置 {len(servers)} 个 MCP 服务器：\n"]
        for s in servers:
            name = s.get("name", "?")
            tp = s.get("transport", "stdio")
            ok = "已连接" if name in _connections else "未连接"
            cnt = len(_connections[name]["tools"]) if name in _connections else 0
            ep = s.get("url", "") if tp == "sse" else f"{s.get('command', '')} {' '.join(s.get('args', []))}"
            lines.append(f"  [{name}] {ok} | {tp} | {cnt} 工具")
            lines.append(f"    {ep}")
        return SkillResult.ok("\n".join(lines))


# ---------------------------------------------------------------------------
# 技能：mcp_list_tools
# ---------------------------------------------------------------------------

class McpListToolsSkill(BaseSkill):
    name = "mcp_list_tools"
    description = "列出已连接 MCP 服务器的所有可用工具及其参数说明"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": {
                        "server_name": {
                            "type": "string",
                            "description": "服务器名称",
                        }
                    },
                    "required": ["server_name"],
                },
            },
        }

    async def execute(self, server_name: str) -> SkillResult:
        try:
            conn = await _ensure_connected(server_name)
        except ConnectionError as e:
            return SkillResult.fail(str(e))

        tools = conn.get("tools", [])
        if not tools:
            return SkillResult.ok(f"服务器 [{server_name}] 无可用工具")

        lines = [f"服务器 [{server_name}] 可用工具（{len(tools)} 个）：\n"]
        for t in tools:
            schema = t.get("inputSchema", {})
            props = schema.get("properties", {})
            required = schema.get("required", [])
            params = []
            for pn, ps in props.items():
                req = " *必填" if pn in required else ""
                params.append(f"    {pn} ({ps.get('type', 'string')}){req}: {ps.get('description', '')[:100]}")
            lines.append(f"  ▶ {t['name']}")
            lines.append(f"    {t.get('description', '无描述')[:200]}")
            if params:
                lines.append("    参数：")
                lines.extend(params)
            lines.append("")
        return SkillResult.ok("\n".join(lines))


# ---------------------------------------------------------------------------
# 技能：mcp_call_tool
# ---------------------------------------------------------------------------

class McpCallToolSkill(BaseSkill):
    name = "mcp_call_tool"
    description = "在已连接的 MCP 服务器上调用指定工具并返回执行结果"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": {
                        "server_name": {
                            "type": "string",
                            "description": "服务器名称",
                        },
                        "tool_name": {
                            "type": "string",
                            "description": "要调用的工具名称",
                        },
                        "arguments": {
                            "type": "string",
                            "description": "工具参数（JSON 对象字符串），如 '{\"key\": \"value\"}'",
                        },
                    },
                    "required": ["server_name", "tool_name"],
                },
            },
        }

    async def execute(self, server_name: str, tool_name: str, arguments: str = "{}") -> SkillResult:
        try:
            conn = await _ensure_connected(server_name)
        except ConnectionError as e:
            return SkillResult.fail(str(e))

        try:
            args = json.loads(arguments) if isinstance(arguments, str) else arguments
        except json.JSONDecodeError as e:
            return SkillResult.fail(f"参数 JSON 解析失败: {e}")

        session = conn.get("session")
        if session is None:
            return SkillResult.fail(f"服务器 [{server_name}] 连接异常，请重新连接")

        try:
            result = await session.call_tool(tool_name, args)
        except Exception as e:
            return SkillResult.fail(f"调用工具 [{tool_name}] 失败: {e}")

        is_error = getattr(result, "isError", False)
        content = getattr(result, "content", [])

        output = []
        for item in content:
            if hasattr(item, "text"):
                output.append(item.text)
            elif hasattr(item, "data"):
                output.append(f"[二进制数据 {len(item.data)} 字节]")
            elif isinstance(item, dict):
                output.append(str(item))
            else:
                output.append(str(item))

        text = "\n".join(output)
        if len(text) > 10000:
            text = text[:10000] + "\n...（结果已截断）"

        if is_error:
            return SkillResult.fail(f"工具 [{tool_name}] 返回错误:\n{text}")
        return SkillResult.ok(text or f"工具 [{tool_name}] 调用完成，无返回内容")
