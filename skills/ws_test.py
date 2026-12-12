"""
WebSocket 测试技能 - ws_test
最小化 WebSocket 安全测试：连接验证 / 消息注入 / 越权检测
"""
import re
import json
import asyncio
from typing import Optional, Dict, List, Any
from urllib.parse import urlparse

from framework.skill_base import BaseSkill, SkillResult


class WebSocketTester:
    """WebSocket 最小化测试器"""

    @staticmethod
    async def test_connectivity(ws_url: str, timeout: int = 5) -> Dict:
        """测试 WebSocket 连接是否可达"""
        result = {
            "connected": False,
            "status": 0,
            "headers": {},
            "detail": "",
        }

        try:
            import aiohttp
            timeout_obj = aiohttp.ClientTimeout(total=timeout)
            async with aiohttp.ClientSession(timeout=timeout_obj) as session:
                async with session.ws_connect(ws_url, ssl=False) as ws:
                    result["connected"] = True
                    result["detail"] = "WebSocket 连接成功"
                    # 获取响应头
                    if hasattr(ws, '_response') and ws._response:
                        result["status"] = ws._response.status
                        result["headers"] = dict(ws._response.headers)
        except aiohttp.ClientError as e:
            result["detail"] = f"连接失败: {type(e).__name__}: {e}"
        except asyncio.TimeoutError:
            result["detail"] = f"连接超时 ({timeout}s)"
        except Exception as e:
            result["detail"] = f"异常: {type(e).__name__}: {e}"

        return result

    @staticmethod
    async def test_message_injection(ws_url: str, test_message: str = "",
                                      timeout: int = 5) -> Dict:
        """
        测试消息注入：发送探针消息并检查 echo
        如果 test_message 为空，则发送 JSON 探针
        """
        result = {
            "vulnerable": False,
            "echo": False,
            "response": "",
            "detail": "",
        }

        if not test_message:
            test_message = json.dumps({"type": "ping", "data": "probe_test_ws"})

        try:
            import aiohttp
            timeout_obj = aiohttp.ClientTimeout(total=timeout)
            async with aiohttp.ClientSession(timeout=timeout_obj) as session:
                async with session.ws_connect(ws_url, ssl=False) as ws:
                    await ws.send_str(test_message)
                    try:
                        msg = await asyncio.wait_for(ws.receive(), timeout=3)
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            resp_text = msg.data
                            result["response"] = resp_text[:500]
                            # 检查是否回显了探针
                            if "probe_test_ws" in resp_text:
                                result["echo"] = True
                                result["vulnerable"] = True
                                result["detail"] = "消息被回显（可能存在注入点）"
                            else:
                                result["detail"] = f"收到响应但未回显: {resp_text[:100]}"
                        elif msg.type == aiohttp.WSMsgType.CLOSE:
                            result["detail"] = "服务端关闭了连接"
                        else:
                            result["detail"] = f"收到非文本响应: {msg.type}"
                    except asyncio.TimeoutError:
                        result["detail"] = "发送消息后无响应（超时）"
                        # 无响应可能是正常行为
        except Exception as e:
            result["detail"] = f"消息注入测试异常: {type(e).__name__}: {e}"

        return result

    @staticmethod
    async def test_auth_bypass(ws_url: str, timeout: int = 5) -> Dict:
        """
        测试认证绕过：不带任何认证信息连接
        """
        result = {
            "no_auth_connected": False,
            "protected": True,
            "detail": "",
        }

        try:
            import aiohttp
            # 不携带任何 Cookie 或 Authorization 头
            timeout_obj = aiohttp.ClientTimeout(total=timeout)
            # 清除可能残留的默认 headers
            headers = {
                "User-Agent": "Mozilla/5.0 Chrome/125.0",
                "Origin": ws_url.replace("wss://", "https://").replace("ws://", "http://"),
            }
            async with aiohttp.ClientSession(timeout=timeout_obj, headers=headers) as session:
                async with session.ws_connect(ws_url, ssl=False, headers={
                    "Origin": headers["Origin"],
                }) as ws:
                    result["no_auth_connected"] = True
                    result["protected"] = False
                    result["detail"] = "⚠️ 无需认证即可连接 WebSocket（存在越权风险）"
        except aiohttp.ClientResponseError as e:
            if e.status in (401, 403):
                result["detail"] = f"需认证（HTTP {e.status}），安全"
            else:
                result["detail"] = f"HTTP {e.status}: {e.message}"
        except Exception as e:
            err_str = str(e)
            if "401" in err_str or "403" in err_str:
                result["detail"] = "需认证，安全"
            else:
                result["detail"] = f"连接失败: {type(e).__name__}"
                # 连接失败不代表不安全，可能是 URL 不对

        return result


class WsTestSkill(BaseSkill):
    """
    WebSocket 安全测试技能
    最小化探测：连接验证 / 消息注入 / 认证绕过
    """
    name = "ws_test"
    description = (
        "WebSocket 安全测试（最小化）：连接可达性验证、无认证消息注入探针、越权连接检测。"
        "不进行大规模消息 fuzz。"
    )
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": (
                    "WebSocket 安全测试（最小化）：测试 WebSocket 端点是否可无认证连接、"
                    "是否回显用户消息（注入风险）、是否需认证。使用 ws:// 或 wss:// URL。"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "ws_url": {
                            "type": "string",
                            "description": "WebSocket URL，如 wss://example.com/ws 或 ws://example.com:8080/chat"
                        },
                        "test_type": {
                            "type": "string",
                            "enum": ["all", "connectivity", "injection", "auth"],
                            "description": "测试类型：all/全部, connectivity/连接性, injection/消息注入, auth/认证绕过",
                            "default": "all"
                        },
                        "test_message": {
                            "type": "string",
                            "description": "自定义测试消息（injection 测试时发送），默认发送 JSON ping 探针"
                        },
                        "timeout": {
                            "type": "integer",
                            "description": "超时秒数，默认 5",
                            "default": 5
                        }
                    },
                    "required": ["ws_url"]
                }
            }
        }

    async def execute(self, ws_url: str, test_type: str = "all",
                      test_message: str = "", timeout: int = 5) -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(ws_url, str):
                ws_url = str(ws_url)
            if not isinstance(test_type, str):
                test_type = str(test_type) if test_type else "all"
            if not isinstance(test_message, str):
                test_message = str(test_message) if test_message else ""
            if not isinstance(timeout, int):
                try:
                    timeout = int(timeout)
                except (ValueError, TypeError):
                    timeout = 5

            # 验证 URL 格式
            if not ws_url.startswith(("ws://", "wss://")):
                return SkillResult.fail("WebSocket URL 应以 ws:// 或 wss:// 开头")

            lines = []
            lines.append("=" * 50)
            lines.append("  WebSocket 安全测试报告")
            lines.append("=" * 50)
            lines.append(f"  URL: {ws_url}")
            lines.append(f"  测试类型: {test_type}")
            lines.append("")

            if test_type in ("all", "connectivity"):
                lines.append("[1] 连接性测试")
                lines.append("-" * 30)
                conn = await WebSocketTester.test_connectivity(ws_url, timeout)
                icon = "✅" if conn["connected"] else "❌"
                lines.append(f"  {icon} 连接: {'成功' if conn['connected'] else '失败'}")
                if conn["headers"]:
                    server = conn["headers"].get("Server", "")
                    if server:
                        lines.append(f"     Server: {server}")
                lines.append(f"     详情: {conn['detail']}")
                lines.append("")

            if test_type in ("all", "injection"):
                lines.append("[2] 消息注入探针")
                lines.append("-" * 30)
                inj = await WebSocketTester.test_message_injection(ws_url, test_message, timeout)
                icon = "🔴" if inj["vulnerable"] else "🟢"
                lines.append(f"  {icon} 注入风险: {'存在' if inj['vulnerable'] else '未发现'}")
                lines.append(f"     详情: {inj['detail']}")
                if inj["response"]:
                    lines.append(f"     响应: {inj['response'][:200]}")
                lines.append("")

            if test_type in ("all", "auth"):
                lines.append("[3] 认证绕过检测")
                lines.append("-" * 30)
                auth = await WebSocketTester.test_auth_bypass(ws_url, timeout)
                if auth["no_auth_connected"]:
                    icon = "🔴"
                    lines.append(f"  {icon} 无需认证即可连接")
                elif auth["protected"]:
                    icon = "✅"
                    lines.append(f"  {icon} 需要认证（安全）")
                else:
                    icon = "⚠️"
                    lines.append(f"  {icon} 无法确定")
                lines.append(f"     详情: {auth['detail']}")
                lines.append("")

            lines.append("=" * 50)
            return SkillResult.ok("\n".join(lines))

        except Exception as e:
            return SkillResult.fail(f"WebSocket 测试失败: {type(e).__name__}: {e}")
