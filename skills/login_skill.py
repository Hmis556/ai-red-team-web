"""
通用登录技能 - 支持多平台、多方式的登录功能
功能：
  1. API 登录：通过 POST 请求发送账号密码获取 Token
  2. 表单登录：模拟浏览器表单提交
  3. 浏览器辅助：打开本地页面让用户手动登录
  4. 凭证管理：保存/加载/列出/删除登录凭证
"""
import asyncio
import http.cookies
import json
import os
import ssl
import http.server
import urllib.parse
import urllib.request
import urllib.error
import logging
from typing import Dict, List, Optional, Any
from urllib.parse import urljoin
from framework.skill_base import BaseSkill, SkillResult
from framework.credential_manager import CredentialManager, Credential
logger = logging.getLogger(__name__)
# 全局凭证管理器实例
_credential_manager = CredentialManager()

# ============================================================
# Skill 1: API 登录

# ============================================================

class ApiLoginSkill(BaseSkill):
    """API 登录 - 通过 POST 请求调用登录接口获取 Token"""
    name = "api_login"
    description = "通过 API 接口登录：发送账号密码到登录接口，自动获取并保存 Token/Cookie"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "通过 POST 请求调用登录 API，获取 Token 或 Cookie 并保存",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "登录 API 地址，如 https://example.com/api/login"
                        },
                        "username": {
                            "type": "string",
                            "description": "用户名/邮箱/手机号"
                        },
                        "password": {
                            "type": "string",
                            "description": "密码"
                        },
                        "platform": {
                            "type": "string",
                            "description": "平台名称（用于保存凭证，如 资产灯塔/企业微信），默认从 URL 自动提取"
                        },
                        "token_field": {
                            "type": "string",
                            "description": "响应中 Token 的字段路径，如 data.token 或 token，默认自动检测"
                        },
                        "extra_fields": {
                            "type": "string",
                            "description": "额外请求体字段（JSON 格式），如 {\"captcha\":\"abc\"}"
                        },
                        "request_method": {
                            "type": "string",
                            "enum": ["POST", "GET"],
                            "description": "请求方法，默认 POST",
                            "default": "POST"
                        },
                        "content_type": {
                            "type": "string",
                            "enum": ["json", "form"],
                            "description": "请求内容格式：json（application/json）或 form（application/x-www-form-urlencoded）",
                            "default": "json"
                        },
                        "save_credential": {
                            "type": "boolean",
                            "description": "是否保存凭证到本地，默认 true",
                            "default": True
                        }
                    },
                    "required": ["url", "username", "password"]
                }
            }
        }
    async def execute(
        self,
        url: str,
        username: str,
        password: str,
        platform: str = "",
        token_field: str = "",
        extra_fields: str = "",
        request_method: str = "POST",
        content_type: str = "json",
        save_credential: bool = True,
    ) -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(url, str):
                url = str(url)
            if not isinstance(username, str):
                username = str(username)
            if not isinstance(password, str):
                password = str(password)
            if not isinstance(platform, str):
                platform = str(platform) if platform else ""
            if not isinstance(token_field, str):
                token_field = str(token_field) if token_field else ""
            if not isinstance(request_method, str):
                request_method = str(request_method) if request_method else "POST"
            if not isinstance(content_type, str):
                content_type = str(content_type) if content_type else "json"
            if isinstance(save_credential, str):
                save_credential = save_credential.lower() in ("true", "1", "yes")

            if not platform:
                platform = urllib.parse.urlparse(url).netloc or url
            # 构建请求体
            body_data: Dict = {"username": username, "password": password}
            if extra_fields:
                # 支持 dict 直接输入
                if isinstance(extra_fields, dict):
                    extra = extra_fields
                elif isinstance(extra_fields, str):
                    try:
                        extra = json.loads(extra_fields)
                    except json.JSONDecodeError:
                        return SkillResult.fail(f"extra_fields 格式错误，应为 JSON: {extra_fields}")
                else:
                    return SkillResult.fail(f"extra_fields 类型不支持: {type(extra_fields).__name__}")
                body_data.update(extra)
            # 发送请求
            if content_type == "json":
                data_bytes = json.dumps(body_data).encode("utf-8")
                headers = {"Content-Type": "application/json"}
            else:
                data_bytes = urllib.parse.urlencode(body_data).encode("utf-8")
                headers = {"Content-Type": "application/x-www-form-urlencoded"}
            headers["User-Agent"] = (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
            )
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(
                url, data=data_bytes, headers=headers, method=request_method
            )
            try:
                loop = asyncio.get_event_loop()
                response = await loop.run_in_executor(
                    None, lambda: urllib.request.urlopen(req, timeout=30, context=ssl_ctx)
                )
                resp_body = response.read().decode("utf-8", errors="replace")
            except urllib.error.HTTPError as e:
                resp_body = e.read().decode("utf-8", errors="replace")
                return SkillResult.fail(
                    f"登录请求失败 (HTTP {e.code}):\n{resp_body[:1000]}"
                )
            # 解析响应
            try:
                resp_data = json.loads(resp_body)
            except json.JSONDecodeError:
                # 非 JSON 响应，尝试提取 Cookie
                cookies = self._extract_cookies(response)
                if cookies:
                    cred = Credential(
                        platform=platform, account=username, password=password,
                        cookies=cookies, login_url=url, login_method="api"
                    )
                    if save_credential:
                        _credential_manager.save_credential(cred)
                    return SkillResult.ok(
                        f"✅ 登录成功！通过 Cookie 认证\n"
                        f"平台: {platform}\n账号: {username}\n"
                        f"Cookie: 已获取并保存"
                    )
                return SkillResult.fail(f"登录响应不是 JSON，无法解析:\n{resp_body[:500]}")
            # 从 JSON 中提取 Token
            token = self._extract_token(resp_data, token_field) if token_field else (
                self._auto_extract_token(resp_data)
            )
            cookies = self._extract_cookies(response)
            auth_headers = {}
            if token:
                auth_headers = {
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json"
                }
            # 保存凭证
            if save_credential and (token or cookies):
                cred = Credential(
                    platform=platform, account=username, password=password,
                    token=token, cookies=cookies, headers=auth_headers,
                    login_url=url, login_method="api",
                    extra={"raw_response_summary": json.dumps(resp_data, ensure_ascii=False)[:200]},
                )
                _credential_manager.save_credential(cred)
            # 构建结果
            parts = [f"✅ 登录成功！平台: {platform}"]
            if token:
                parts.append(f"Token: {token[:50]}{'...' if len(token) > 50 else ''}")
            if cookies:
                parts.append(f"Cookie: 已获取 ({len(cookies)} 项)")
            if auth_headers:
                parts.append(f"认证头: {json.dumps(auth_headers, ensure_ascii=False)}")
            parts.append(f"\n凭证已{'保存' if save_credential else '返回'}")
            return SkillResult.ok("\n".join(parts))
        except Exception as e:
            return SkillResult.fail(f"API 登录失败: {type(e).__name__}: {e}")
    @staticmethod
    def _extract_token(data: Any, field_path: str) -> Optional[str]:
        """按字段路径提取 Token（如 data.token）"""
        parts = field_path.split(".")
        current = data
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return str(current) if current else None
    @staticmethod
    def _auto_extract_token(data: Any) -> Optional[str]:
        """自动检测 Token 字段"""
        token_keys = ["token", "access_token", "accessToken", "access-token",
                      "jwt", "jwt_token", "auth_token", "session_id",
                      "sid", "api_key", "apikey"]
        if isinstance(data, dict):
            for key in token_keys:
                if key in data and data[key]:
                    return str(data[key])
            # 递归查找
            for value in data.values():
                if isinstance(value, (dict, list)):
                    result = ApiLoginSkill._auto_extract_token(value)
                    if result:
                        return result
        elif isinstance(data, list) and data:
            return ApiLoginSkill._auto_extract_token(data[0])
        return None
    @staticmethod
    def _extract_cookies(response) -> Optional[Dict[str, str]]:
        """从响应中提取 Cookie（使用标准库解析，正确处理 Expires 中的逗号）"""
        set_cookie_header = response.headers.get("Set-Cookie")
        if not set_cookie_header:
            return None
        cookies = {}
        # SimpleCookie 能正确处理多 Cookie 和 Expires 中的逗号
        try:
            sc = http.cookies.SimpleCookie(set_cookie_header)
            for key, morsel in sc.items():
                cookies[key] = morsel.value
        except Exception:
            # 回退：手动解析
            for item in set_cookie_header.split(","):
                for part in item.split(";"):
                    part = part.strip()
                    if "=" in part and part.split("=")[0].strip().lower() not in (
                        "path", "domain", "expires", "max-age", "secure", "httponly", "samesite"
                    ):
                        k, v = part.split("=", 1)
                        cookies[k.strip()] = v.strip()
        return cookies if cookies else None

# ============================================================
# Skill 2: 凭证管理

# ============================================================

class CredentialManageSkill(BaseSkill):
    """凭证管理 - 查看、列出、删除已保存的登录凭证"""
    name = "credential_manage"
    description = "管理已保存的登录凭证：列出所有凭证、查看详情、删除过期或无效的凭证"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "管理已保存的登录凭证：列出/查看/删除/刷新凭证",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["list", "detail", "delete", "delete_platform", "refresh"],
                            "description": "操作类型：list(列出所有) / detail(查看详情) / delete(删除指定) / delete_platform(删除平台) / refresh(清除过期)"
                        },
                        "platform": {
                            "type": "string",
                            "description": "平台名称（detail/delete/delete_platform 时需要）"
                        },
                        "account": {
                            "type": "string",
                            "description": "账号（detail/delete 时需要）"
                        }
                    },
                    "required": ["action"]
                }
            }
        }
    async def execute(
        self,
        action: str,
        platform: str = "",
        account: str = "",
    ) -> SkillResult:
        try:
            if action == "list":
                summary = _credential_manager.to_summary()
                platforms = _credential_manager.list_platforms()
                result = summary
                if platforms:
                    result += f"\n📂 已记录的平台: {', '.join(platforms)}"
                return SkillResult.ok(result)
            elif action == "detail":
                if not platform or not account:
                    return SkillResult.fail("查看详情需要提供 platform 和 account")
                cred = _credential_manager.get_credential(platform, account)
                if not cred:
                    return SkillResult.fail(f"未找到 {platform}/{account} 的凭证")
                return SkillResult.ok(
                    f"📋 凭证详情:\n{cred.to_summary()}\n"
                    f"   密码: {'已保存' if cred.password else '未保存'}\n"
                    f"   Token: {cred.token[:30] + '...' if cred.token and len(cred.token) > 30 else cred.token or '无'}\n"
                    f"   Cookie: {json.dumps(cred.cookies, ensure_ascii=False)[:200] if cred.cookies else '无'}"
                )
            elif action == "delete":
                if not platform or not account:
                    return SkillResult.fail("删除需要提供 platform 和 account")
                ok = _credential_manager.delete_credential(platform, account)
                return SkillResult.ok(f"已删除 {platform}/{account}" if ok else f"未找到 {platform}/{account}")
            elif action == "delete_platform":
                if not platform:
                    return SkillResult.fail("删除平台需要提供 platform")
                count = _credential_manager.delete_platform(platform)
                return SkillResult.ok(f"已删除平台 '{platform}' 的 {count} 条凭证")
            elif action == "refresh":
                all_creds = _credential_manager.list_all()
                expired = [c for c in all_creds if c.is_expired]
                for c in expired:
                    _credential_manager.delete_credential(c.platform, c.account)
                return SkillResult.ok(f"已清除 {len(expired)} 条过期凭证，剩余 {_credential_manager.count()} 条有效凭证")
            else:
                return SkillResult.fail(f"未知操作: {action}，支持: list/detail/delete/delete_platform/refresh")
        except Exception as e:
            return SkillResult.fail(f"凭证管理失败: {type(e).__name__}: {e}")

# ============================================================
# Skill 3: 使用已保存凭证访问

# ============================================================

class AuthenticatedRequestSkill(BaseSkill):
    """使用已保存的凭证发送认证请求"""
    name = "auth_request"
    description = "使用已保存的登录凭证（Token/Cookie）访问需要认证的 API 接口"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "使用已保存的登录凭证向需要认证的 API 发送请求",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "请求的 API 地址"
                        },
                        "platform": {
                            "type": "string",
                            "description": "平台名称（使用该平台保存的凭证进行认证）"
                        },
                        "account": {
                            "type": "string",
                            "description": "账号（可选，默认使用该平台第一个有效凭证）"
                        },
                        "method": {
                            "type": "string",
                            "enum": ["GET", "POST", "PUT", "DELETE"],
                            "description": "请求方法，默认 GET",
                            "default": "GET"
                        },
                        "body": {
                            "type": "string",
                            "description": "请求体（JSON 字符串），POST/PUT 时需要"
                        },
                        "params": {
                            "type": "string",
                            "description": "URL 查询参数（JSON 格式），如 {\"page\":1,\"size\":20}"
                        }
                    },
                    "required": ["url", "platform"]
                }
            }
        }
    async def execute(
        self,
        url: str,
        platform: str,
        account: str = "",
        method: str = "GET",
        body: str = "",
        params: str = "",
    ) -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(url, str):
                url = str(url)
            if not isinstance(platform, str):
                platform = str(platform)
            if not isinstance(account, str):
                account = str(account) if account else ""
            if not isinstance(method, str):
                method = str(method) if method else "GET"

            # 获取凭证
            cred = None
            if account:
                cred = _credential_manager.get_valid_credential(platform, account)
            else:
                creds = _credential_manager.get_credentials_by_platform(platform)
                for c in creds:
                    if c.is_valid:
                        cred = c
                        break
            if not cred:
                return SkillResult.fail(
                    f"未找到平台 '{platform}' 的有效凭证。请先使用 api_login 登录，"
                    f"或使用 credential_manage 查看已有凭证。"
                )
            # 构建请求头
            headers = {
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
                ),
            }
            if cred.headers:
                headers.update(cred.headers)
            if cred.token and not cred.headers:
                headers["Authorization"] = f"Bearer {cred.token}"
            if cred.cookies:
                cookie_str = "; ".join(f"{k}={v}" for k, v in cred.cookies.items())
                headers["Cookie"] = cookie_str
            # 构建 URL 查询参数
            full_url = url
            if params:
                # 支持 dict 直接输入
                if isinstance(params, dict):
                    param_dict = params
                elif isinstance(params, str):
                    try:
                        param_dict = json.loads(params)
                    except json.JSONDecodeError:
                        return SkillResult.fail(f"params 格式错误: {params}")
                else:
                    return SkillResult.fail(f"params 类型不支持: {type(params).__name__}")
                query_string = urllib.parse.urlencode(param_dict)
                separator = "&" if "?" in url else "?"
                full_url = f"{url}{separator}{query_string}"
            # 构建请求体
            data_bytes = None
            if body and method in ("POST", "PUT"):
                # 支持 dict 直接输入
                if isinstance(body, dict):
                    data_bytes = json.dumps(body).encode("utf-8")
                elif isinstance(body, str):
                    try:
                        body_dict = json.loads(body)
                        data_bytes = json.dumps(body_dict).encode("utf-8")
                    except json.JSONDecodeError:
                        data_bytes = body.encode("utf-8")
                else:
                    data_bytes = str(body).encode("utf-8")
                headers.setdefault("Content-Type", "application/json")
            # 发送请求
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(
                full_url, data=data_bytes, headers=headers, method=method
            )
            try:
                loop = asyncio.get_event_loop()
                response = await loop.run_in_executor(
                    None, lambda: urllib.request.urlopen(req, timeout=30, context=ssl_ctx)
                )
                resp_body = response.read().decode("utf-8", errors="replace")
                status = response.status
            except urllib.error.HTTPError as e:
                resp_body = e.read().decode("utf-8", errors="replace")
                status = e.code
                if status == 401 or status == 403:
                    return SkillResult.fail(
                        f"认证失败 (HTTP {status})，凭证可能已过期。\n"
                        f"请使用 credential_manage refresh 清除过期凭证，"
                        f"然后重新登录。\n响应: {resp_body[:500]}"
                    )
                return SkillResult.fail(f"请求失败 (HTTP {status}):\n{resp_body[:1000]}")
            # 尝试格式化 JSON
            try:
                resp_data = json.loads(resp_body)
                formatted = json.dumps(resp_data, indent=2, ensure_ascii=False)
            except json.JSONDecodeError:
                formatted = resp_body
            # 截取过长内容
            if len(formatted) > 4000:
                formatted = formatted[:4000] + f"\n\n...（响应过长，截断至 4000 字符）"
            return SkillResult.ok(
                f"请求成功 (HTTP {status})\n"
                f"URL: {full_url}\n"
                f"认证方式: {'Token' if cred.token else 'Cookie'}\n"
                f"{'-' * 40}\n"
                f"{formatted}"
            )
        except Exception as e:
            return SkillResult.fail(f"认证请求失败: {type(e).__name__}: {e}")

# ============================================================
# Skill 4: Selenium 浏览器全自动登录

# ============================================================

class BrowserLoginSkill(BaseSkill):
    """
    Selenium 浏览器辅助登录（手动确认模式）
    自动打开浏览器 → 填入手机号 → 等待用户完成人机验证并手动确认 → 提取凭证
    """
    name = "browser_login"
    description = "Selenium 浏览器辅助登录：自动打开浏览器并填入账号，用户手动完成登录后在状态页点击「确认」按钮，然后提取 Cookie/Token"
    version = "3.1.0"
    author = "system"
    # 全局状态（跨线程共享）
    _login_result: Dict = {"status": "waiting", "cookie": "", "token": "", "message": ""}
    _target_url: str = ""
    _phone: str = ""
    _platform: str = ""
    _local_port: int = 18888
    _driver = None
    _http_server = None

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "Selenium 全自动登录：打开浏览器自动填入手机号，用户完成人机验证后自动检测登录成功并提取 Cookie/Token",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "目标网站的登录页面 URL，如 https://chat.deepseek.com/sign_in"
                        },
                        "phone": {
                            "type": "string",
                            "description": "手机号/用户名/邮箱"
                        },
                        "platform": {
                            "type": "string",
                            "description": "平台名称（用于保存凭证），默认从 URL 提取"
                        },
                        "phone_selector": {
                            "type": "string",
                            "description": "手机号/账号输入框的 CSS 选择器，默认自动检测"
                        },
                        "port": {
                            "type": "integer",
                            "description": "本地状态监控页端口，默认 18888",
                            "default": 18888
                        }
                    },
                    "required": ["url", "phone"]
                }
            }
        }
    async def execute(
        self,
        url: str,
        phone: str,
        platform: str = "",
        phone_selector: str = "",
        port: int = 18888,
    ) -> SkillResult:
        import asyncio
        import threading
        import time
        import webbrowser
        import os
        import http.server
        from selenium import webdriver
        from selenium.webdriver.chrome.service import Service
        from selenium.webdriver.chrome.options import Options
        from selenium.webdriver.common.by import By
        from selenium.webdriver.support.ui import WebDriverWait
        from selenium.webdriver.support import expected_conditions as EC
        if not platform:
            platform = urllib.parse.urlparse(url).netloc or url
        # 重置全局状态
        cls = self.__class__
        cls._login_result = {"status": "waiting", "cookie": "", "token": "", "message": ""}
        cls._target_url = url
        cls._phone = phone
        cls._platform = platform
        cls._local_port = port
        # ---- 1. 启动本地 HTTP 状态页 ----
        server = http.server.HTTPServer(("127.0.0.1", port), _StatusHandler)
        cls._http_server = server
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        webbrowser.open(f"http://127.0.0.1:{port}")
        # ---- 2. 查找 ChromeDriver ----
        chromedriver_path = self._find_chromedriver()
        if not chromedriver_path:
            return SkillResult.fail(
                "未找到 ChromeDriver。请安装 Chrome 浏览器后重试。\n"
                "或手动指定 chromedriver 路径，参考:\n"
                "https://googlechromelabs.github.io/chrome-for-testing/"
            )
        # ---- 3. 启动 Chrome 浏览器 ----
        try:
            options = Options()
            options.add_argument('--no-sandbox')
            options.add_argument('--disable-dev-shm-usage')
            options.add_argument('--window-size=1200,900')
            # 尝试自动检测 Chrome 路径
            chrome_paths = [
                r'C:\Program Files\Google\Chrome\Application\chrome.exe',
                r'C:\Program Files (x86)\Google\Chrome\Application\chrome.exe',
                os.path.expanduser('~') + r'\AppData\Local\Google\Chrome\Application\chrome.exe',
            ]
            for cp in chrome_paths:
                if os.path.exists(cp):
                    options.binary_location = cp
                    break
            service = Service(executable_path=chromedriver_path)
            driver = webdriver.Chrome(service=service, options=options)
            cls._driver = driver
        except Exception as e:
            cls._login_result["status"] = "error"
            cls._login_result["message"] = f"启动浏览器失败: {e}"
            return SkillResult.fail(f"启动 Chrome 浏览器失败: {e}\n请确认已安装 Chrome 和 ChromeDriver")
        # ---- 4. 执行自动登录流程 ----
        try:
            result_msg = await self._do_auto_login(
                driver, url, phone, phone_selector
            )
            return SkillResult.ok(result_msg)
        except Exception as e:
            cls._login_result["status"] = "error"
            cls._login_result["message"] = f"{type(e).__name__}: {str(e)}"
            return SkillResult.fail(f"自动登录失败: {type(e).__name__}: {e}")
    async def _do_auto_login(
        self, driver, url: str, phone: str,
        phone_selector: str
    ) -> str:
        import asyncio
        from selenium.webdriver.common.by import By
        cls = self.__class__
        # --- 步骤 1: 打开登录页 ---
        driver.get(url)
        await asyncio.sleep(3)
        # --- 步骤 2: 自动填入手机号 ---
        phone_selectors = [
            phone_selector,
            "input[type='tel']",
            "input[type='email']",
            "input[name='phone']",
            "input[name='mobile']",
            "input[name='email']",
            "input[name='username']",
            "input[id*='phone']",
            "input[id*='mobile']",
            "input[id*='email']",
            "input[id*='username']",
            "input[placeholder*='手机']",
            "input[placeholder*='邮箱']",
            "input[placeholder*='账号']",
            "input[placeholder*='Phone']",
            "input[placeholder*='Email']",
        ]
        phone_selectors = [s for s in phone_selectors if s]
        phone_input = None
        for sel in phone_selectors:
            try:
                elems = driver.find_elements(By.CSS_SELECTOR, sel)
                for e in elems:
                    if e.is_displayed():
                        phone_input = e
                        break
                if phone_input:
                    break
            except Exception:
                continue
        if phone_input:
            phone_input.clear()
            phone_input.send_keys(phone)
            cls._login_result["message"] = f"已自动填入账号: {phone}"
        else:
            cls._login_result["message"] = "未找到输入框，请在浏览器中手动填入账号"
        # --- 步骤 3: 等待用户在状态页手动确认「登录成功」 ---
        cls._login_result["message"] += " 请在浏览器中完成登录，然后在状态页点击「确认登录成功」"
        max_wait = 600
        waited = 0
        while waited < max_wait:
            if cls._login_result["status"] == "confirmed":
                break
            await asyncio.sleep(2)
            waited += 2
            if waited % 30 == 0:
                cls._login_result["message"] = (
                    f"等待你确认登录... 已过 {waited} 秒\n"
                    f"请在 Chrome 中完成操作后，到状态页 http://127.0.0.1:{cls._local_port} "
                    f"点击「确认登录成功」按钮"
                )
        if cls._login_result["status"] != "confirmed":
            cls._login_result["status"] = "error"
            cls._login_result["message"] = "登录超时（10分钟），用户未确认登录"
            return "❌ 登录超时（10分钟）。请在浏览器中完成登录后，到状态页手动确认。"
        # --- 步骤 4: 用户已确认，提取 Cookie 和 Token ---
        await asyncio.sleep(1)
        cookies = driver.get_cookies()
        cookie_parts = [f"{c['name']}={c['value']}" for c in cookies]
        cookie_str = "; ".join(cookie_parts)
        token = self._extract_browser_token(driver)
        # 更新状态
        cls._login_result["status"] = "completed"
        cls._login_result["cookie"] = cookie_str or "(无 Cookie)"
        cls._login_result["token"] = token or "(无 Token)"
        cls._login_result["message"] = "登录成功，凭证已提取"
        # 保存凭证到凭证管理器
        cookies_dict = {c["name"]: c["value"] for c in cookies} if cookies else {}
        cred = Credential(
            platform=cls._platform, account=phone,
            cookies=cookies_dict, token=token,
            login_url=url, login_method="selenium",
        )
        _credential_manager.save_credential(cred)
        # 构建输出
        parts = [
            f"## ✅ 登录成功！凭证已提取\n",
            f"**平台**: {cls._platform}",
            f"**账号**: {phone}",
        ]
        if cookie_str:
            parts.append(f"**Cookie** ({len(cookies)} 项): `{cookie_str[:200]}{'...' if len(cookie_str) > 200 else ''}`")
        if token:
            parts.append(f"**Token**: `{token[:80]}{'...' if len(token) > 80 else ''}`")
        parts.append(f"\n📊 状态页: http://127.0.0.1:{cls._local_port} 可查看完整凭证")
        parts.append("🔑 凭证已自动保存，可使用 auth_request 或 credential_manage 查看")
        return "\n".join(parts)
    def _extract_browser_token(self, driver) -> str:
        """从浏览器 localStorage 和 cookie 中提取 Token"""
        token = ""
        # 1. 常见 key 精确查找
        token_keys = [
            'token', 'access_token', 'auth_token', 'userToken',
            'Authorization', 'bearerToken', 'accessToken',
            'session_token', 'api_token', 'jwt_token',
        ]
        for key in token_keys:
            try:
                val = driver.execute_script(
                    f"return localStorage.getItem('{key}') || ''"
                )
                if val:
                    token = val
                    return token
            except Exception:
                continue
        # 2. 模糊搜索含 token/auth 的所有 key
        try:
            all_items = driver.execute_script("""
                var r = {};
                for (var i = 0; i < localStorage.length; i++) {
                    var k = localStorage.key(i);
                    if (k.toLowerCase().includes('token') ||
                        k.toLowerCase().includes('auth') ||
                        k.toLowerCase().includes('jwt') ||
                        k.toLowerCase().includes('bearer')) {
                        r[k] = localStorage.getItem(k);
                    }
                }
                return r;
            """)
            for k, v in all_items.items():
                if isinstance(v, str) and len(v) > 10 and not token:
                    token = v
        except Exception:
            pass
        # 3. 检查 document.cookie 中是否有 token
        if not token:
            try:
                doc_cookie = driver.execute_script("return document.cookie")
                for part in doc_cookie.split(";"):
                    part = part.strip()
                    for tk in token_keys:
                        if part.lower().startswith(tk.lower() + "="):
                            token = part.split("=", 1)[1]
                            return token
            except Exception:
                pass
        return token
    def _find_chromedriver(self) -> str:
        """自动查找 ChromeDriver 路径"""
        import os
        from pathlib import Path
        # 常见位置
        candidates = [
            # Selenium Manager 缓存
            str(Path.home() / '.cache' / 'selenium'),
            # 用户自定义
            os.environ.get('CHROMEDRIVER_PATH', ''),
            # 当前目录
            'chromedriver.exe',
            'chromedriver',
            # PATH 中
        ]
        for base in candidates:
            if not base:
                continue
            p = Path(base)
            if p.is_file():
                return str(p)
            if p.is_dir():
                # 递归查找 chromedriver.exe
                for f in p.rglob('chromedriver.exe'):
                    return str(f)
                for f in p.rglob('chromedriver'):
                    return str(f)
        # 最后尝试直接用 chromedriver（可能在 PATH 中）
        import shutil
        c = shutil.which('chromedriver')
        if c:
            return c
        c = shutil.which('chromedriver.exe')
        if c:
            return c
        return ""

class _StatusHandler(http.server.BaseHTTPRequestHandler):
    """Selenium 登录状态页 - 等待用户手动确认后提取凭证"""

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/status":
            self._json(BrowserLoginSkill._login_result)
        else:
            self._serve_page()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/confirm":
            # 用户点击了「确认登录成功」
            BrowserLoginSkill._login_result["status"] = "confirmed"
            BrowserLoginSkill._login_result["message"] = "用户已确认登录，正在提取凭证..."
            self._json({"status": "ok"})
        else:
            self.send_response(404)
            self.end_headers()
    def _json(self, data: dict, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())
    def _serve_page(self):
        s = BrowserLoginSkill._login_result
        target = BrowserLoginSkill._target_url
        phone = BrowserLoginSkill._phone
        st = s.get("status", "waiting")
        msg = s.get("message", "")
        cookie = s.get("cookie", "")
        token = s.get("token", "")
        # 状态判断
        if st == "completed":
            css_class = "done"; icon = "&#9989;"; status_txt = "登录成功！凭证已提取"
            show_confirm = "none"; show_extract = "none"; show_result = "block"
            s2_done = "done"; s3_done = "done"
            cookie_count = str(len(cookie.split(";"))) if cookie else "0"
        elif st == "confirmed":
            css_class = "extracting"; icon = "&#9203;"; status_txt = "正在提取凭证..."
            show_confirm = "none"; show_extract = "block"; show_result = "none"
            s2_done = "done"; s3_done = ""
            cookie_count = "0"
        elif st == "error":
            css_class = "error"; icon = "&#10060;"; status_txt = msg or "出错"
            show_confirm = "none"; show_extract = "none"; show_result = "none"
            s2_done = ""; s3_done = ""
            cookie_count = "0"
        else:
            css_class = "waiting"; icon = "&#9203;"; status_txt = msg or "等待操作..."
            show_confirm = "block"; show_extract = "none"; show_result = "none"
            s2_done = ""; s3_done = ""
            cookie_count = "0"
        html = """<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>登录辅助 - """ + target + """</title>
<style>
*{margin:0;padding:0;box-sizing:border-box;}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Arial,sans-serif;
  background:linear-gradient(135deg,#667eea 0%,#764ba2 100%);
  min-height:100vh;display:flex;justify-content:center;align-items:center;padding:20px;}
.card{background:#fff;border-radius:16px;box-shadow:0 20px 60px rgba(0,0,0,0.3);
  padding:40px;width:100%;max-width:600px;}
h1{font-size:22px;color:#333;margin-bottom:4px;}
.subtitle{color:#888;font-size:14px;margin-bottom:24px;}
.info{background:#f5f7ff;border-radius:8px;padding:12px 16px;margin-bottom:16px;font-size:14px;}
.info label{color:#666;display:block;margin-bottom:2px;font-size:12px;}
.info .val{color:#333;font-weight:600;word-break:break-all;}
.status-box{border-radius:10px;padding:20px;margin-bottom:20px;text-align:center;font-size:18px;font-weight:600;}
.waiting{background:#fff3cd;color:#856404;}
.extracting{background:#cce5ff;color:#004085;}
.done{background:#d4edda;color:#155724;}
.error{background:#f8d7da;color:#721c24;}
.btn-confirm{display:block;width:100%;padding:16px 40px;border:none;border-radius:12px;
  font-size:18px;font-weight:700;cursor:pointer;background:#10b981;color:#fff;
  transition:all 0.2s;}
.btn-confirm:hover{transform:translateY(-2px);box-shadow:0 8px 25px rgba(16,185,129,0.4);}
.btn-confirm:disabled{background:#ccc;cursor:not-allowed;transform:none;box-shadow:none;}
pre{background:#f1f3f4;border-radius:8px;padding:16px;font-size:12px;
  overflow-x:auto;white-space:pre-wrap;word-break:break-all;margin-top:16px;}
.steps{margin:16px 0;}
.step{display:flex;align-items:flex-start;padding:10px 12px;margin-bottom:8px;
  background:#f9fafb;border-radius:8px;font-size:14px;}
.step-num{width:24px;height:24px;border-radius:50%;background:#667eea;color:#fff;
  display:flex;align-items:center;justify-content:center;font-size:12px;
  font-weight:600;margin-right:10px;flex-shrink:0;}
.step.done .step-num{background:#10b981;}
.step-text{color:#555;}
.step.done .step-text{color:#065f46;}
</style></head>
<body>
<div class="card">
<h1>""" + icon + """ 登录辅助</h1>
<p class="subtitle">Chrome 浏览器已自动打开，请按步骤操作</p>
<div class="info"><label>目标网站</label><div class="val">""" + target + """</div></div>
<div class="info"><label>账号</label><div class="val">""" + phone + """</div></div>
<div class="status-box """ + css_class + """">
<span id="statusText">""" + status_txt + """</span>
</div>
<div class="steps">
<div class="step done"><span class="step-num">1</span><span class="step-text">脚本已自动填入账号并打开登录页</span></div>
<div class="step """ + s2_done + """"><span class="step-num">2</span>
<span class="step-text">在 Chrome 中完成「人机验证 + 输入验证码 + 点击登录」</span></div>
<div class="step """ + s3_done + """"><span class="step-num">3</span>
<span class="step-text">点击下方按钮，提取凭证</span></div>
</div>
<div id="confirmSection" style="display:""" + show_confirm + """">
<div style="background:#f0fdf4;border:2px solid #86efac;border-radius:12px;padding:16px;text-align:center;margin:16px 0;">
<p style="font-size:14px;color:#166534;margin-bottom:12px;">在 Chrome 中登录成功后，点击：</p>
<button class="btn-confirm" onclick="confirmLogin()" id="confirmBtn">
  &#9989; 我已登录成功，提取凭证
</button>
</div>
</div>
<div id="extractingSection" style="display:""" + show_extract + """">
<div style="background:#cce5ff;border:2px solid #66b0ff;border-radius:12px;padding:16px;text-align:center;margin:16px 0;">
<p style="font-size:16px;color:#004085;">&#9203; 正在提取凭证，请稍候...</p>
</div>
</div>
<pre id="resultPre" style="display:""" + show_result + """">
Cookie (""" + cookie_count + """ 项):
""" + cookie + """
Token:
""" + token + """
</pre>
<p style="text-align:center;font-size:12px;color:#999;margin-top:16px;">
页面每 3 秒自动刷新
</p>
</div>
<script>
function confirmLogin() {
  var btn = document.getElementById('confirmBtn');
  btn.disabled = true;
  btn.textContent = '提交中...';
  fetch('/confirm', {method:'POST'})
    .then(function(r){return r.json();})
    .then(function(d){
      if(d.status === 'ok'){ window.location.reload(); }
    })
    .catch(function(){
      btn.disabled = false;
      btn.textContent = '我已登录成功，提取凭证';
    });
}
function check() {
  fetch('/status').then(function(r){return r.json();}).then(function(d){
    if(d.status === 'completed' || d.status === 'confirmed' || d.status === 'error'){
      window.location.reload();
    }
  }).catch(function(){});
}
setInterval(check, 3000);
</script>
</body></html>"""
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(html.encode("utf-8"))

    def log_message(self, *args):
        pass
