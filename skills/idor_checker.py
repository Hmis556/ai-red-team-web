"""
IDOR 越权检测技能 - idor_checker
水平/垂直越权检测，通过遍历参数值判断是否存在越权
"""
import asyncio
import json
import random
from typing import Dict, List, Optional
from urllib.parse import urlparse, urlencode

import aiohttp

from framework.skill_base import BaseSkill, SkillResult


UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0"


class IdorChecker:
    """IDOR 越权检测引擎"""

    @staticmethod
    async def check(
        session: aiohttp.ClientSession,
        base_url: str,
        param: str,
        own_value: str,
        target_range: str,
        method: str = "GET",
        auth_header: Optional[Dict[str, str]] = None,
        match_mode: str = "auto",
    ) -> Dict:
        result = {
            "vulnerable": False,
            "type": "IDOR",
            "found": [],
            "baseline": {},
            "detail": "",
        }

        # 解析遍历范围
        targets = IdorChecker._parse_range(target_range)
        if not targets:
            result["detail"] = "无法解析 target_range"
            return result

        # 1. 基线采集
        own_resp = await IdorChecker._req(session, base_url, param, own_value, method, auth_header)
        if not own_resp["body"]:
            result["detail"] = "无法访问基线URL"
            return result

        # 无权限基线（用无效值）
        forbid_resp = await IdorChecker._req(session, base_url, param, "__INVALID_ID__", method, auth_header)
        result["baseline"] = {
            "own_status": own_resp["status"],
            "own_length": len(own_resp["body"]),
            "own_body_snippet": own_resp["body"][:200],
            "forbid_status": forbid_resp["status"],
            "forbid_length": len(forbid_resp["body"]) if forbid_resp["body"] else 0,
        }

        # 2. 遍历
        for val in targets:
            if val == own_value:
                continue
            resp = await IdorChecker._req(session, base_url, param, val, method, auth_header)
            if IdorChecker._is_idor(resp, own_resp, forbid_resp, match_mode):
                result["vulnerable"] = True
                result["found"].append({
                    "value": val,
                    "url": resp.get("url", ""),
                    "status": resp["status"],
                    "length": len(resp["body"]) if resp["body"] else 0,
                    "body_snippet": (resp["body"][:300] if resp["body"] else ""),
                })
                # 找到第一个即返回，避免大量请求
                break

        if result["vulnerable"]:
            result["detail"] = f"发现越权！可访问他人资源 (value={result['found'][0]['value']})"
        else:
            result["detail"] = f"已测试 {len(targets)} 个目标值，未发现越权"

        return result

    @staticmethod
    def _parse_range(range_str: str) -> List[str]:
        if "," in range_str:
            return [v.strip() for v in range_str.split(",") if v.strip()]
        if "-" in range_str:
            parts = range_str.split("-")
            try:
                start, end = int(parts[0]), int(parts[1])
                if end - start > 2000:
                    return [str(i) for i in range(start, start + 20)]
                return [str(i) for i in range(start, end + 1)]
            except ValueError:
                pass
        return [range_str]

    @staticmethod
    async def _req(
        session: aiohttp.ClientSession,
        base_url: str,
        param: str,
        value: str,
        method: str = "GET",
        auth_header: Optional[Dict[str, str]] = None,
    ) -> Dict:
        headers = {"User-Agent": UA}
        if auth_header:
            headers.update(auth_header)
        try:
            if method == "GET":
                parsed = list(urlparse(base_url))
                qs = dict(__import__("urllib.parse").parse_qsl(parsed[4]))
                qs[param] = value
                parsed[4] = urlencode(qs)
                url = __import__("urllib.parse").urlunparse(parsed)
                async with session.get(url, headers=headers, ssl=False, timeout=10) as resp:
                    body = await resp.text(errors="replace")
                    return {"url": url, "body": body, "status": resp.status}
            else:
                data = urlencode({param: value}).encode()
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                async with session.post(base_url, data=data, headers=headers, ssl=False, timeout=10) as resp:
                    body = await resp.text(errors="replace")
                    return {"url": base_url, "body": body, "status": resp.status}
        except Exception as e:
            return {"body": None, "status": 0, "error": str(e)}

    @staticmethod
    def _is_idor(resp: Dict, own: Dict, forbid: Dict, mode: str) -> bool:
        if resp.get("body") is None:
            return False

        own_status = own.get("status", 0)
        forbid_status = forbid.get("status", 0)
        resp_status = resp.get("status", 0)

        if mode == "strict":
            return resp_status == own_status and resp_status not in (401, 403, 404)

        if resp_status == own_status and own_status in (401, 403, 404):
            return False

        if resp_status == forbid_status and forbid_status in (401, 403, 404):
            return False

        if resp_status == 200 and forbid_status in (401, 403):
            return True

        own_len = len(own.get("body") or "")
        resp_len = len(resp.get("body") or "")
        if own_len > 0 and resp_len > 0:
            ratio = abs(resp_len - own_len) / max(own_len, 1)
            if ratio < 0.2 and resp_status == own_status:
                if resp.get("body") != own.get("body"):
                    return True

        return False


class IdorCheckerSkill(BaseSkill):
    name = "idor_checker"
    description = "IDOR 越权检测：水平/垂直越权，通过遍历参数值判断是否存在越权漏洞"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": (
                    "IDOR越权检测：通过遍历参数值（如ID），判断是否存在水平/垂直越权。"
                    "需要目标URL（含参数）、自己的资源值、遍历范围"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "目标请求URL（含参数，如 /api/user/1001）"
                        },
                        "param": {
                            "type": "string",
                            "description": "要遍历的参数名（如 id/user_id/uid）"
                        },
                        "own_value": {
                            "type": "string",
                            "description": "自己资源的参数值（基线）"
                        },
                        "target_range": {
                            "type": "string",
                            "description": "遍历范围（如 \"1000-1010\" 或逗号分隔列表 \"1001,1002,1003\"）"
                        },
                        "method": {
                            "type": "string",
                            "enum": ["GET", "POST"],
                            "default": "GET",
                            "description": "请求方法"
                        },
                        "auth_header": {
                            "type": "string",
                            "description": "认证头JSON（如 {\"Authorization\": \"Bearer xxx\"} 或 {\"Cookie\": \"session=xxx\"}）",
                            "default": ""
                        },
                        "match_mode": {
                            "type": "string",
                            "enum": ["auto", "strict", "lenient"],
                            "default": "auto",
                            "description": "匹配模式：auto自动判断, strict严格模式, lenient宽松模式"
                        },
                    },
                    "required": ["url", "param", "own_value", "target_range"]
                }
            }
        }

    async def execute(self, url: str, param: str, own_value: str, target_range: str,
                      method: str = "GET", auth_header: str = "", match_mode: str = "auto") -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(url, str):
                url = str(url)
            if not isinstance(param, str):
                param = str(param)
            if not isinstance(own_value, str):
                own_value = str(own_value)
            if not isinstance(target_range, str):
                target_range = str(target_range)
            if not isinstance(method, str):
                method = str(method) if method else "GET"
            if not isinstance(match_mode, str):
                match_mode = str(match_mode) if match_mode else "auto"

            auth_headers = None
            if auth_header:
                # 支持 dict 直接输入
                if isinstance(auth_header, dict):
                    auth_headers = auth_header
                elif isinstance(auth_header, str):
                    try:
                        auth_headers = json.loads(auth_header)
                    except (json.JSONDecodeError, TypeError):
                        return SkillResult.fail(f"auth_header 格式错误，应为JSON字符串或字典对象")
                else:
                    return SkillResult.fail(f"auth_header 类型不支持: {type(auth_header).__name__}")

            connector = aiohttp.TCPConnector(ssl=False, limit=5)
            async with aiohttp.ClientSession(connector=connector) as session:
                result = await IdorChecker.check(
                    session, url, param, own_value, target_range,
                    method, auth_headers, match_mode
                )

            status_icon = "🔴" if result["vulnerable"] else "🟢"
            lines = [
                f"{status_icon} [IDOR] 越权检测",
                f"   URL: {url}",
                f"   参数: {param} (own={own_value})",
                f"   结果: {result['detail']}",
            ]

            baseline = result.get("baseline", {})
            lines.append(f"   基线: 自己→{baseline.get('own_status')}({baseline.get('own_length')}B), 无权限→{baseline.get('forbid_status')}({baseline.get('forbid_length')}B)")

            for found in result.get("found", []):
                lines.append(f"   越权: value={found['value']} status={found['status']} length={found['length']}B snippet={found['body_snippet'][:100]}")

            return SkillResult.ok({
                "output": "\n".join(lines),
                "details": result,
            })

        except Exception as e:
            return SkillResult.fail(f"IDOR检测失败: {type(e).__name__}: {e}")
