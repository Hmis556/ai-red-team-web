"""
API 未授权访问检测技能 - api_unauth
检测API端点是否存在鉴权缺失/鉴权绕过漏洞
"""
import asyncio
import json
from typing import Dict, List, Optional
from urllib.parse import urljoin

import aiohttp

from framework.skill_base import BaseSkill, SkillResult


UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0"


class ApiUnauthChecker:
    """API 未授权访问检测引擎"""

    @staticmethod
    async def check(
        session: aiohttp.ClientSession,
        target: str,
        endpoints: List[str],
        auth_token: str = "",
        auth_type: str = "Bearer",
        test_methods: Optional[List[str]] = None,
        body_template: str = "",
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict:
        result = {
            "vulnerable": False,
            "type": "API_Unauth",
            "found": [],
            "detail": "",
        }

        if test_methods is None:
            test_methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"]

        for endpoint in endpoints:
            full_url = urljoin(target, endpoint)

            # 1. 鉴权基线（带有效Token）
            auth_headers = ApiUnauthChecker._build_auth_headers(auth_token, auth_type, extra_headers)
            baseline = await ApiUnauthChecker._req(session, full_url, "GET", auth_headers)

            if not baseline["body"]:
                continue

            # 2. 无Token测试
            no_auth_result = await ApiUnauthChecker._test_no_auth(
                session, full_url, endpoint, baseline, test_methods, body_template, extra_headers
            )
            if no_auth_result:
                result["vulnerable"] = True
                result["found"].append(no_auth_result)

            # 3. 空Token/无效Token测试
            if not result["vulnerable"]:
                token_bypass = await ApiUnauthChecker._test_token_bypass(
                    session, full_url, endpoint, baseline, auth_type, test_methods, body_template, extra_headers
                )
                if token_bypass:
                    result["vulnerable"] = True
                    result["found"].append(token_bypass)

            # 4. HTTP Method越权测试
            if not result["vulnerable"]:
                method_bypass = await ApiUnauthChecker._test_method_bypass(
                    session, full_url, endpoint, baseline, auth_type, auth_token,
                    test_methods, body_template, extra_headers
                )
                if method_bypass:
                    result["vulnerable"] = True
                    result["found"].append(method_bypass)

            # 找到一个端点存在未授权即可返回
            if result["vulnerable"]:
                break

        if result["vulnerable"]:
            result["detail"] = f"发现 {len(result['found'])} 个未授权可访问的端点"
        else:
            result["detail"] = f"已测试 {len(endpoints)} 个端点，均需鉴权"

        return result

    @staticmethod
    def _build_auth_headers(token: str, auth_type: str, extra_headers: Optional[Dict] = None) -> Dict:
        headers = {"User-Agent": UA}
        if token and auth_type == "Bearer":
            headers["Authorization"] = f"Bearer {token}"
        elif token and auth_type == "Basic":
            import base64
            headers["Authorization"] = f"Basic {base64.b64encode(token.encode()).decode()}"
        elif token and auth_type == "Cookie":
            headers["Cookie"] = token
        elif token:
            headers[auth_type] = token
        if extra_headers:
            headers.update(extra_headers)
        return headers

    @staticmethod
    async def _test_no_auth(session, url, endpoint, baseline, methods, body_template, extra_headers) -> Optional[Dict]:
        for method in methods:
            headers = {"User-Agent": UA}
            if extra_headers:
                headers.update(extra_headers)
            resp = await ApiUnauthChecker._req(session, url, method, headers, body_template)
            if ApiUnauthChecker._is_bypassed(resp, baseline, method):
                return {
                    "endpoint": endpoint,
                    "method": method,
                    "bypass_type": "no_auth",
                    "detail": f"无需鉴权即可访问 ({method} {endpoint})",
                    "status": resp["status"],
                    "length": len(resp["body"]) if resp["body"] else 0,
                    "body_snippet": (resp["body"][:300] if resp["body"] else ""),
                }
        return None

    @staticmethod
    async def _test_token_bypass(session, url, endpoint, baseline, auth_type, methods, body_template, extra_headers) -> Optional[Dict]:
        test_tokens = [
            ("empty_Bearer", "Bearer "),
            ("null_token", "Bearer null"),
            ("undefined_token", "Bearer undefined"),
            ("invalid_token", "Bearer invalid"),
            ("empty", ""),
        ]
        for desc, token_val in test_tokens:
            for method in methods:
                headers = {"User-Agent": UA}
                if token_val:
                    if auth_type == "Bearer":
                        headers["Authorization"] = token_val
                    elif auth_type == "Cookie":
                        headers["Cookie"] = token_val
                    else:
                        headers[auth_type] = token_val
                if extra_headers:
                    headers.update(extra_headers)
                resp = await ApiUnauthChecker._req(session, url, method, headers, body_template)
                if ApiUnauthChecker._is_bypassed(resp, baseline, method):
                    return {
                        "endpoint": endpoint,
                        "method": method,
                        "bypass_type": "token_bypass",
                        "detail": f"Token绕过 ({desc}): {method} {endpoint}",
                        "payload": token_val,
                        "status": resp["status"],
                        "length": len(resp["body"]) if resp["body"] else 0,
                        "body_snippet": (resp["body"][:300] if resp["body"] else ""),
                    }
        return None

    @staticmethod
    async def _test_method_bypass(session, url, endpoint, baseline, auth_type, auth_token, methods, body_template, extra_headers) -> Optional[Dict]:
        auth_get_resp = await ApiUnauthChecker._req(
            session, url, "GET",
            ApiUnauthChecker._build_auth_headers(auth_token, auth_type, extra_headers)
        )

        for method in methods:
            if method == "GET" or method == "OPTIONS":
                continue
            headers = ApiUnauthChecker._build_auth_headers(auth_token, auth_type, extra_headers)
            resp = await ApiUnauthChecker._req(session, url, method, headers, body_template)
            if resp["status"] not in (401, 403, 405) and resp["status"] != auth_get_resp["status"]:
                return {
                    "endpoint": endpoint,
                    "method": method,
                    "bypass_type": "method_bypass",
                    "detail": f"HTTP Method越权 ({method} {endpoint}) 状态={resp['status']}",
                    "status": resp["status"],
                    "length": len(resp["body"]) if resp["body"] else 0,
                    "body_snippet": (resp["body"][:300] if resp["body"] else ""),
                }

        # OPTIONS探测
        opts_headers = ApiUnauthChecker._build_auth_headers(auth_token, auth_type, extra_headers)
        opts_resp = await ApiUnauthChecker._req(session, url, "OPTIONS", opts_headers)
        if opts_resp["status"] == 200 and opts_resp["headers"]:
            allow = opts_resp["headers"].get("Allow", "")
            if allow:
                return {
                    "endpoint": endpoint,
                    "method": "OPTIONS",
                    "bypass_type": "options_disclosure",
                    "detail": f"OPTIONS泄露: Allow={allow}",
                    "status": 200,
                }

        return None

    @staticmethod
    async def _req(session: aiohttp.ClientSession, url: str, method: str,
                   headers: Dict, body_template: str = "") -> Dict:
        try:
            data = None
            if method in ("POST", "PUT", "PATCH") and body_template:
                data = body_template.encode() if isinstance(body_template, str) else body_template
                if "Content-Type" not in str(headers):
                    try:
                        json.loads(body_template)
                        headers["Content-Type"] = "application/json"
                    except (json.JSONDecodeError, TypeError):
                        headers["Content-Type"] = "application/x-www-form-urlencoded"

            async with session.request(method, url, headers=headers, data=data,
                                       ssl=False, timeout=10) as resp:
                body = await resp.text(errors="replace")
                return {"body": body, "status": resp.status, "headers": dict(resp.headers)}
        except Exception as e:
            return {"body": None, "status": 0, "headers": {}, "error": str(e)}

    @staticmethod
    def _is_error_page(body: str) -> bool:
        """检测响应是否为错误页面"""
        if not body:
            return True
        error_indicators = [
            "error", "错误", "exception", "异常", "not found", "未找到",
            "internal server error", "服务器内部错误", "bad request", "错误请求",
            "unauthorized", "未授权", "forbidden", "禁止访问", "timeout", "超时",
            "service unavailable", "服务不可用", "gateway error", "网关错误",
            "access denied", "拒绝访问", "permission denied", "权限拒绝",
            "invalid", "无效", "failed", "失败", "cannot", "无法"
        ]
        body_lower = body.lower()
        # 计算错误指标出现次数
        error_count = sum(1 for indicator in error_indicators if indicator in body_lower)
        # 如果错误指标超过2个，可能是错误页面
        return error_count >= 2

    @staticmethod
    def _is_success_response(body: str, status: int) -> bool:
        """检测响应是否为成功响应"""
        if not body:
            return False
        # 状态码为200系列
        if not (200 <= status < 300):
            return False
        # 检查是否为错误页面
        if ApiUnauthChecker._is_error_page(body):
            return False
        # 检查响应长度，太短可能是错误
        if len(body) < 100:
            return False
        return True

    @staticmethod
    def _calculate_similarity(text1: str, text2: str) -> float:
        """计算两个文本的相似度（简单实现）"""
        if not text1 or not text2:
            return 0.0
        # 使用简单的字符重叠计算相似度
        set1 = set(text1)
        set2 = set(text2)
        intersection = len(set1.intersection(set2))
        union = len(set1.union(set2))
        return intersection / union if union > 0 else 0.0

    @staticmethod
    def _is_bypassed(resp: Dict, baseline: Dict, method: str = "GET") -> bool:
        if resp.get("body") is None:
            return False

        resp_status = resp.get("status", 0)
        base_status = baseline.get("status", 0)
        resp_body = resp.get("body") or ""
        base_body = baseline.get("body") or ""

        # 1. 明确的拒绝状态码
        if resp_status in (401, 403, 404):
            return False

        # 2. 检查响应是否为成功响应
        if not ApiUnauthChecker._is_success_response(resp_body, resp_status):
            return False

        # 3. 检查响应长度是否足够（避免误判短响应）
        resp_len = len(resp_body)
        base_len = len(base_body)
        if resp_len < 100:
            return False

        # 4. 检查响应内容是否与基线相似（避免误判错误页面）
        similarity = ApiUnauthChecker._calculate_similarity(resp_body, base_body)
        if similarity > 0.8:  # 相似度太高，可能是同一页面
            return True  # 这种情况通常是真正的未授权访问

        # 5. 检查响应是否包含敏感数据特征
        sensitive_patterns = [
            "token", "access_token", "jwt", "session", "cookie",
            "password", "密码", "secret", "密钥", "api_key", "apikey",
            "admin", "管理员", "root", "user", "用户", "email", "邮箱",
            "phone", "手机", "address", "地址", "id", "身份证"
        ]
        body_lower = resp_body.lower()
        sensitive_count = sum(1 for pattern in sensitive_patterns if pattern in body_lower)
        
        # 如果包含多个敏感数据特征，可能是真正的未授权访问
        if sensitive_count >= 3:
            return True

        # 6. 检查响应是否与基线有显著差异
        if base_len > 0:
            # 如果响应长度与基线相差太大，可能是不同的内容
            length_ratio = resp_len / base_len
            if length_ratio > 2 or length_ratio < 0.5:
                # 长度差异大，需要进一步检查
                if sensitive_count >= 1:
                    return True

        return False


class ApiUnauthCheckSkill(BaseSkill):
    name = "api_unauth"
    description = "API 未授权访问检测：检测API端点是否存在鉴权缺失、Token绕过、Method越权漏洞"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": (
                    "API未授权访问检测：对API端点列表执行未授权访问测试。"
                    "包括无Token访问、空/无效Token绕过、HTTP Method越权、OPTIONS泄露。"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "目标域名或API基础URL（如 https://api.example.com）"
                        },
                        "endpoints": {
                            "type": "string",
                            "description": "API路径列表，JSON数组格式（如 [\"/api/user\", \"/api/admin\"]），或逗号分隔"
                        },
                        "auth_token": {
                            "type": "string",
                            "description": "有效Token（用于获取鉴权基线）",
                            "default": ""
                        },
                        "auth_type": {
                            "type": "string",
                            "enum": ["Bearer", "Cookie", "Basic", "Custom"],
                            "default": "Bearer",
                            "description": "认证类型"
                        },
                        "test_methods": {
                            "type": "string",
                            "description": "要测试的HTTP方法，JSON数组（默认 [\"GET\",\"POST\",\"PUT\",\"DELETE\",\"PATCH\",\"OPTIONS\"]）",
                            "default": ""
                        },
                        "body_template": {
                            "type": "string",
                            "description": "POST/PUT时的请求体模板（JSON字符串）",
                            "default": ""
                        },
                        "headers": {
                            "type": "string",
                            "description": "自定义请求头JSON（如 {\"X-Custom\": \"value\"}）",
                            "default": ""
                        },
                    },
                    "required": ["target", "endpoints"]
                }
            }
        }

    async def execute(self, target: str, endpoints: str,
                      auth_token: str = "", auth_type: str = "Bearer",
                      test_methods: str = "",
                      body_template: str = "", headers: str = "") -> SkillResult:
        try:
            # 解析 endpoints
            ep_list = self._parse_list(endpoints)
            if not ep_list:
                return SkillResult.fail("endpoints 为空或格式错误")

            # 解析 test_methods
            methods = None
            if test_methods:
                try:
                    methods = json.loads(test_methods)
                    if not isinstance(methods, list):
                        methods = None
                except (json.JSONDecodeError, TypeError):
                    methods = None

            # 解析额外 headers
            extra_headers = None
            if headers:
                try:
                    extra_headers = json.loads(headers)
                    if not isinstance(extra_headers, dict):
                        extra_headers = None
                except (json.JSONDecodeError, TypeError):
                    extra_headers = None

            connector = aiohttp.TCPConnector(ssl=False, limit=5)
            async with aiohttp.ClientSession(connector=connector) as session:
                result = await ApiUnauthChecker.check(
                    session, target, ep_list, auth_token, auth_type,
                    methods, body_template, extra_headers
                )

            status_icon = "🔴" if result["vulnerable"] else "🟢"
            lines = [
                f"{status_icon} [API未授权] 检测结果",
                f"   目标: {target}",
                f"   端点数: {len(ep_list)}",
                f"   结果: {result['detail']}",
            ]
            
            # 区分已确认和疑似漏洞
            confirmed_count = 0
            suspected_count = 0
            
            for found in result.get("found", []):
                # 根据判断逻辑确定是已确认还是疑似
                bypass_type = found.get("bypass_type", "")
                detail = found.get("detail", "")
                
                # 如果是明确的绕过类型，标记为已确认
                if bypass_type in ("no_auth", "token_bypass", "method_bypass"):
                    status_mark = "✅ 已确认"
                    confirmed_count += 1
                else:
                    status_mark = "⚠️ 疑似"
                    suspected_count += 1
                
                lines.append(f"   {status_mark} [{bypass_type}] {detail}")
                if found.get("body_snippet"):
                    lines.append(f"     → 响应: {found['body_snippet'][:150]}")
            
            # 添加统计摘要
            if result["vulnerable"]:
                lines.append(f"   📊 统计: 已确认 {confirmed_count} 个, 疑似 {suspected_count} 个")
            
            return SkillResult.ok({"output": "\n".join(lines), "details": result})

        except Exception as e:
            return SkillResult.fail(f"API未授权检测失败: {type(e).__name__}: {e}")

    @staticmethod
    def _parse_list(raw) -> List[str]:
        # 支持列表直接输入
        if isinstance(raw, list):
            return [str(item).strip() for item in raw if str(item).strip()]
        # 支持字符串输入
        if isinstance(raw, str):
            raw = raw.strip()
            if raw.startswith("["):
                try:
                    items = json.loads(raw)
                    if isinstance(items, list):
                        return [str(item).strip() for item in items if str(item).strip()]
                except json.JSONDecodeError:
                    pass
            if "," in raw:
                return [item.strip().strip("\"'") for item in raw.split(",") if item.strip()]
            if raw:
                return [raw]
        return []
