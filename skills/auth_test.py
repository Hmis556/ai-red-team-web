"""
凭证与认证测试技能 - auth_test
默认密码测试 / JWT 分析 / OAuth 流程分析 / Session 固定检测
遵循最小化原则：每种测试仅 1-2 次请求
"""
import re
import json
import base64
import asyncio
import hashlib
import hmac
from typing import Optional, Dict, List, Any, Tuple
from urllib.parse import urljoin, urlparse, urlencode

from framework.skill_base import BaseSkill, SkillResult


# ============================================================
# 工具函数
# ============================================================

async def _http_request(url: str, method: str = "GET",
                         data: bytes = None, headers: dict = None,
                         timeout: int = 10,
                         return_headers: bool = False) -> Tuple[Optional[str], int, dict]:
    import aiohttp
    try:
        timeout_obj = aiohttp.ClientTimeout(total=timeout)
        async with aiohttp.ClientSession(timeout=timeout_obj) as session:
            kwargs = {"headers": headers, "ssl": False, "allow_redirects": True}
            if method != "GET" and data:
                kwargs["data"] = data
                if not headers or "Content-Type" not in (headers or {}):
                    h = {**(headers or {}), "Content-Type": "application/x-www-form-urlencoded"}
                    kwargs["headers"] = h
            async with session.request(method, url, **kwargs) as resp:
                body = await resp.text(errors="replace")
                resp_headers = dict(resp.headers) if return_headers else {}
                # 同时获取 Set-Cookie
                if return_headers:
                    resp_headers["_cookies"] = {k: v.value for k, v in resp.cookies.items()}
                return body, resp.status, resp_headers
    except Exception as e:
        return None, 0, {"_error": str(e)}


# ============================================================
# 默认密码测试
# ============================================================

class DefaultPasswordTest:
    """默认凭证测试（最多5组，单次尝试）"""

    # Top 常见默认凭证（最小化原则：仅5组）
    DEFAULT_CREDS = [
        ("admin", "admin"),
        ("admin", "123456"),
        ("root", "root"),
        ("test", "test"),
        ("guest", "guest"),
    ]

    @staticmethod
    async def test(login_url: str, username_param: str = "username",
                    password_param: str = "password",
                    method: str = "POST",
                    success_indicator: str = "") -> Dict:
        """
        测试默认凭证
        success_indicator: 登录成功时的响应特征（如 "logout"、"dashboard"、空则自动判断状态码变化）
        """
        result = {"type": "DefaultPassword", "found": False, "credential": "", "detail": ""}

        # 先获取失败基线
        fail_data = urlencode({username_param: "___nonexist___", password_param: "___wrong___"}).encode()
        _, fail_status, _ = await _http_request(login_url, method, fail_data)

        for username, password in DefaultPasswordTest.DEFAULT_CREDS:
            data = urlencode({username_param: username, password_param: password}).encode()
            body, status, headers = await _http_request(login_url, method, data, return_headers=True)

            # 判断登录成功
            login_success = False
            if success_indicator and body:
                login_success = success_indicator.lower() in body.lower()
            elif status != fail_status and status in (200, 302):
                login_success = True
            elif body and len(body) != 0:
                # 与失败基线比较响应长度
                fail_body, _, _ = await _http_request(login_url, method, fail_data)
                if fail_body and abs(len(body) - len(fail_body)) > 100:
                    login_success = True

            if login_success:
                result["found"] = True
                result["credential"] = f"{username}:{password}"
                result["detail"] = f"默认凭证有效: {username}/{password}"
                result["cookies"] = headers.get("_cookies", {})
                break

        if not result["found"]:
            result["detail"] = f"已测试 {len(DefaultPasswordTest.DEFAULT_CREDS)} 组常见默认凭证，均未成功"

        return result


# ============================================================
# JWT 分析
# ============================================================

class JwtAnalyzer:
    """JWT Token 安全分析（仅解析，不破解）"""

    @staticmethod
    def analyze(token: str) -> Dict:
        result = {
            "type": "JWT",
            "valid_format": False,
            "algorithm": "",
            "risks": [],
            "header": {},
            "payload": {},
            "detail": "",
        }

        parts = token.strip().split(".")
        if len(parts) != 3:
            result["detail"] = "Token 格式非标准 JWT（应为 header.payload.signature）"
            return result

        result["valid_format"] = True

        # 解码 Header
        for idx, part_name in [(0, "header"), (1, "payload")]:
            try:
                # 补齐 Base64 padding
                padded = parts[idx] + "=" * (4 - len(parts[idx]) % 4)
                decoded = base64.urlsafe_b64decode(padded).decode("utf-8", errors="replace")
                result[part_name] = json.loads(decoded)
            except Exception:
                result["detail"] = f"无法解码 {part_name}"
                return result

        # 算法分析
        alg = result["header"].get("alg", "")
        result["algorithm"] = alg

        if alg.lower() == "none":
            result["risks"].append("CRITICAL: 算法为 'none'，签名可被绕过")
        elif alg.lower().startswith("hs"):
            result["risks"].append("HS 算法使用对称密钥，需确保密钥强度足够")
        elif alg.lower().startswith("rs") or alg.lower().startswith("es"):
            result["risks"].append("RS/ES 算法使用非对称密钥，安全性较好")
        else:
            result["risks"].append(f"使用非标准算法: {alg}")

        # Payload 分析
        payload = result["payload"]
        if "exp" in payload:
            import time
            exp = payload["exp"]
            if exp < time.time():
                result["risks"].append("Token 已过期")
        if "iat" not in payload:
            result["risks"].append("缺少 iat（签发时间）声明")
        if "sub" in payload:
            result["detail"] += f"  Subject: {payload['sub']}"

        result["detail"] = (result["detail"] or "JWT 格式有效") + f" | 算法: {alg}"

        return result


# ============================================================
# JWT 弱密钥破解
# ============================================================

class JwtCracker:
    """JWT 弱密钥破解器（字典爆破 HS-* 系列）"""

    COMMON_SECRETS = [
        "secret", "123456", "admin", "password", "jwt_secret",
        "supersecret", "changeme", "test", "dev", "production",
        "12345", "1234", "123", "qwerty", "abc123", "letmein",
        "welcome", "monkey", "dragon", "master", "login", "abc",
        "pass", "passwd", "p@ssw0rd", "administrator", "root",
        "toor", "user", "guest", "temp", "temp123", "demo",
        "default", "s3cret", "mysecret", "my_secret", "jwt",
        "token", "auth", "authorization", "bearer", "key",
        "secretkey", "secret_key", "api_key", "apikey",
        "private", "public", "hmac", "sha256", "sha384", "sha512",
        "test123", "test1234", "test12345", "admin123", "admin1234",
        "root123", "pass123", "password123", "Password",
        "Admin", "Secret", "ChangeMe", "changeme123",
        "1q2w3e4r", "qwe123", "asd123", "zxc123",
        "iloveyou", "sunshine", "princess", "football", "baseball",
        "welcome1", "welcome123", "Welcome", "Welcome1",
        "123456789", "12345678", "1234567", "1234567890",
        "000000", "111111", "222222", "333333", "444444",
        "555555", "666666", "777777", "888888", "999999",
        "abc123456", "abcd1234", "abcdef", "abcdefg",
        "passw0rd", "p@ssword", "Pa$$word", "Pa$$w0rd",
        "!@#$%^&*", "!@#$%", "123qwe", "qweasd",
        "server", "localhost", "development", "staging",
        "prod", "production_secret", "debug", "debug123",
        "nopass", "nopassword", "empty", "null", "undefined",
        "true", "false", "none", "anonymous",
    ]

    @staticmethod
    def crack(token: str) -> Dict:
        """尝试常见密钥破解 HS-* 系列 JWT"""
        result = {"cracked": False, "secret": "", "payload": {}, "detail": ""}

        parts = token.strip().split(".")
        if len(parts) != 3:
            result["detail"] = "非标准JWT格式"
            return result

        try:
            header_b64 = parts[0]
            payload_b64 = parts[1]

            def _b64_decode(data: str) -> str:
                padding = 4 - len(data) % 4
                if padding != 4:
                    data += "=" * padding
                return base64.urlsafe_b64decode(data).decode("utf-8", errors="replace")

            header = json.loads(_b64_decode(header_b64))
            alg = header.get("alg", "")

            if not alg.lower().startswith("hs"):
                result["detail"] = f"非对称算法({alg})，无法破解"
                return result

            message = f"{header_b64}.{payload_b64}".encode()
            alg_map = {
                "HS256": hashlib.sha256,
                "HS384": hashlib.sha384,
                "HS512": hashlib.sha512,
            }
            hash_func = alg_map.get(alg.upper())
            if not hash_func:
                result["detail"] = f"不支持的算法: {alg}"
                return result

            sig_b64_padded = sig_b64 = parts[2]
            padding = 4 - len(sig_b64) % 4
            if padding != 4:
                sig_b64_padded = sig_b64 + "=" * padding
            sig_raw = base64.urlsafe_b64decode(sig_b64_padded)

            for secret in JwtCracker.COMMON_SECRETS:
                expected = hmac.new(secret.encode(), message, hash_func).digest()
                if hmac.compare_digest(expected, sig_raw):
                    payload = json.loads(_b64_decode(payload_b64))
                    result["cracked"] = True
                    result["secret"] = secret
                    result["payload"] = payload
                    result["detail"] = f"破解成功！密钥: {secret}"
                    return result

            result["detail"] = f"已尝试 {len(JwtCracker.COMMON_SECRETS)} 个常见密钥，均未匹配"

        except Exception as e:
            result["detail"] = f"破解失败: {type(e).__name__}: {e}"

        return result


# ============================================================
# OAuth 流程分析
# ============================================================

class OAuthAnalyzer:
    """OAuth 流程安全分析（最小化探测）"""

    @staticmethod
    async def analyze(auth_url: str) -> Dict:
        result = {
            "type": "OAuth",
            "risks": [],
            "params": {},
            "detail": "",
        }

        parsed = urlparse(auth_url)
        params = {k: v[0] for k, v in __import__('urllib.parse').parse_qs(parsed.query).items()}
        result["params"] = params

        # 检测 OAuth 参数
        if "client_id" not in params and "response_type" not in params:
            result["detail"] = "URL 不含标准 OAuth 参数"
            return result

        # 检查 redirect_uri
        if "redirect_uri" in params:
            redirect = params["redirect_uri"]
            result["detail"] += f"redirect_uri={redirect} | "
            # 简单检测：redirect_uri 是否可能被篡改
            if redirect == "http://localhost" or redirect.startswith("http://"):
                result["risks"].append("redirect_uri 可能可被篡改为任意地址（CSRF/授权码劫持）")

        # 检查 state 参数
        if "state" not in params:
            result["risks"].append("CRITICAL: 缺少 state 参数，存在 CSRF 风险")
        else:
            result["detail"] += f"state 参数存在"

        # 检查 PKCE
        if "code_challenge" not in params and "response_type" in params and "code" in params["response_type"]:
            result["risks"].append("授权码模式未使用 PKCE，存在授权码拦截风险")

        # 检查 response_type
        rt = params.get("response_type", "")
        if "token" in rt:
            result["risks"].append("隐式模式 (Implicit Grant) 存在 Token 泄露风险")
        if rt == "code":
            result["detail"] += " | 授权码模式"

        result["detail"] = result["detail"].strip("| ").strip()
        return result


# ============================================================
# Session 固定检测
# ============================================================

class SessionFixationTest:
    """Session 固定检测：对比登录前后 Cookie"""

    @staticmethod
    async def test(login_url: str, username: str = "test",
                    password: str = "test", cookie_name: str = "") -> Dict:
        result = {"type": "SessionFixation", "vulnerable": False, "detail": ""}

        # 1. 获取登录前 Cookie
        body_before, status_before, headers_before = await _http_request(
            login_url, return_headers=True
        )
        cookies_before = headers_before.get("_cookies", {})

        if not cookies_before:
            result["detail"] = "未获取到登录前 Cookie，无法对比"
            return result

        # 2. 登录
        login_data = urlencode({"username": username, "password": password}).encode()
        body_after, status_after, headers_after = await _http_request(
            login_url, "POST", login_data, return_headers=True
        )
        cookies_after = headers_after.get("_cookies", {})

        if not cookies_after:
            result["detail"] = "登录后未获取到 Cookie"
            return result

        # 3. 对比 Session ID
        session_keys = ["session", "sessionid", "sid", "jsessionid", "phpsessid",
                        "auth", "token", "connect.sid"]
        changed = True

        for key in session_keys:
            before_val = None
            after_val = None
            for ck, cv in cookies_before.items():
                if key in ck.lower():
                    before_val = cv
                    break
            for ck, cv in cookies_after.items():
                if key in ck.lower():
                    after_val = cv
                    break

            if before_val and after_val:
                if before_val == after_val:
                    changed = False
                    result["vulnerable"] = True
                    result["detail"] = (
                        f"Session 固定风险：Session ID 登录前后未变化 "
                        f"({key}={before_val[:20]}...)"
                    )
                    break

        if changed and not result["vulnerable"]:
            result["detail"] = "Session ID 登录前后已变更（安全）"

        return result


# ============================================================
# 认证测试技能主类
# ============================================================

class AuthTestSkill(BaseSkill):
    """
    凭证与认证测试技能
    默认密码 / JWT 分析 / OAuth 流程 / Session 固定
    遵循最小化原则
    """
    name = "auth_test"
    description = (
        "凭证与认证安全测试：默认密码测试(5组)、JWT令牌分析/弱密钥破解、"
        "OAuth流程安全检查、Session固定漏洞检测。最小化探测。"
    )
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": (
                    "凭证与认证安全测试："
                    "default_pwd/测试5组常见默认密码, jwt/解析JWT检测算法和声明问题, "
                    "jwt_crack/弱密钥破解HS系列JWT, "
                    "oauth/检查OAuth redirect_uri/state/PKCE, session/检测Session固定漏洞"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "登录 URL 或 JWT Token 或 OAuth URL（取决于 test_type）"
                        },
                        "test_type": {
                            "type": "string",
                            "enum": ["default_pwd", "jwt", "jwt_crack", "oauth", "session"],
                            "description": "测试类型：default_pwd/默认密码, jwt/JWT分析, jwt_crack/JWT破解, oauth/OAuth检查, session/Session固定"
                        },
                        "username_param": {
                            "type": "string",
                            "description": "用户名参数名（default_pwd/session 时使用）",
                            "default": "username"
                        },
                        "password_param": {
                            "type": "string",
                            "description": "密码参数名（default_pwd 时使用）",
                            "default": "password"
                        },
                        "success_indicator": {
                            "type": "string",
                            "description": "登录成功的响应特征文本（default_pwd 时使用，如 'logout'、'dashboard'），为空则自动判断"
                        },
                        "username": {
                            "type": "string",
                            "description": "测试用用户名（session 测试时使用）",
                            "default": "test"
                        },
                        "password": {
                            "type": "string",
                            "description": "测试用密码（session 测试时使用）",
                            "default": "test"
                        }
                    },
                    "required": ["target", "test_type"]
                }
            }
        }

    async def execute(self, target: str, test_type: str,
                      username_param: str = "username",
                      password_param: str = "password",
                      success_indicator: str = "",
                      username: str = "test",
                      password: str = "test") -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(target, str):
                target = str(target)
            if not isinstance(test_type, str):
                test_type = str(test_type)
            if not isinstance(username_param, str):
                username_param = str(username_param)
            if not isinstance(password_param, str):
                password_param = str(password_param)
            if not isinstance(success_indicator, str):
                success_indicator = str(success_indicator)
            if not isinstance(username, str):
                username = str(username)
            if not isinstance(password, str):
                password = str(password)

            if test_type == "default_pwd":
                result = await DefaultPasswordTest.test(
                    target, username_param, password_param, "POST", success_indicator
                )
                status_icon = "🔴" if result["found"] else "🟢"
                lines = [
                    f"{status_icon} [{result['type']}] 默认密码测试",
                    f"   URL: {target}",
                    f"   结果: {result['detail']}",
                ]

            elif test_type == "jwt":
                result = JwtAnalyzer.analyze(target)
                has_risk = bool(result.get("risks"))
                status_icon = "🔴" if has_risk else "🟢"
                lines = [
                    f"{status_icon} [{result['type']}] JWT 分析",
                    f"   算法: {result['algorithm']}",
                    f"   格式: {'有效' if result['valid_format'] else '无效'}",
                ]
                if result["header"]:
                    lines.append(f"   Header: {json.dumps(result['header'], ensure_ascii=False)}")
                if result["payload"]:
                    pl = result["payload"].copy()
                    for k in list(pl.keys()):
                        if isinstance(pl[k], (int, float)):
                            import datetime
                            pl[k] = f"{pl[k]} ({datetime.datetime.fromtimestamp(pl[k])})" if pl[k] > 1e10 else pl[k]
                    lines.append(f"   Payload: {json.dumps(pl, ensure_ascii=False)[:300]}")
                if result["risks"]:
                    lines.append("   风险:")
                    for r in result["risks"]:
                        lines.append(f"     • {r}")
                lines.append(f"   详情: {result['detail']}")

            elif test_type == "jwt_crack":
                result = JwtCracker.crack(target)
                status_icon = "🔴" if result["cracked"] else "🟢"
                lines = [
                    f"{status_icon} [JWT弱密钥破解] JWT 破解结果",
                    f"   破解状态: {'成功' if result['cracked'] else '失败'}",
                ]
                if result["cracked"]:
                    lines.append(f"   密钥: {result['secret']}")
                    lines.append(f"   Payload: {json.dumps(result['payload'], ensure_ascii=False)[:500]}")
                lines.append(f"   详情: {result['detail']}")

            elif test_type == "oauth":
                # 使用 asyncio 运行
                result = await self._run_oauth(target)
                has_risk = bool(result.get("risks"))
                status_icon = "🔴" if has_risk else "🟢"
                lines = [
                    f"{status_icon} [{result['type']}] OAuth 流程分析",
                    f"   URL: {target}",
                ]
                if result["params"]:
                    safe_params = {k: v[:50] for k, v in result["params"].items()}
                    lines.append(f"   参数: {json.dumps(safe_params, ensure_ascii=False)}")
                if result["risks"]:
                    lines.append("   风险:")
                    for r in result["risks"]:
                        lines.append(f"     • {r}")
                lines.append(f"   详情: {result['detail']}")

            elif test_type == "session":
                result = await SessionFixationTest.test(target, username, password)
                status_icon = "🔴" if result["vulnerable"] else "🟢"
                lines = [
                    f"{status_icon} [{result['type']}] Session 固定检测",
                    f"   URL: {target}",
                    f"   结果: {result['detail']}",
                ]

            else:
                return SkillResult.fail(f"不支持的测试类型: {test_type}")

            return SkillResult.ok("\n".join(lines))

        except Exception as e:
            return SkillResult.fail(f"认证测试失败: {type(e).__name__}: {e}")

    async def _run_oauth(self, target: str) -> Dict:
        """包装 OAuth 分析"""
        return await OAuthAnalyzer.analyze(target)
