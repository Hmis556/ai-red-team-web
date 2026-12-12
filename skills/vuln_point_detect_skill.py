"""
漏洞点探测技能 - vuln_point_detect v2.1 (OPTIMIZED)
- 真实反射检测（多编码尝试，发送标记，不攻击）
- JSON/REST API 请求体参数提取
- 动态路径风险细化 + 轻量错误探测
- 请求头注入无害验证
- 精确 API 提取（过滤噪音）
- 输出可直接用于 exploit_verify 技能
- 并发控制 + 重试机制
"""
import asyncio
import json
import random
import re
import string
import urllib.parse
from html.parser import HTMLParser
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse, parse_qs

import aiohttp

from framework.skill_base import BaseSkill, SkillResult


# ========================= 辅助工具 =========================
def _rand_marker(length=8):
    """生成随机标记"""
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=length))


UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/16.5",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0",
]

# 并发限制
MAX_CONCURRENT = 8

# ========================= HTML 解析器（增强） =========================
class HtmlFormExtractor(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.forms: List[dict] = []
        self.links: List[str] = []
        self.scripts: List[str] = []
        self._current_form = None
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)
        if tag == "a":
            href = attrs_dict.get("href", "")
            if href and not href.startswith("#") and not href.startswith("javascript:"):
                self.links.append(urljoin(self.base_url, href))
        elif tag == "form":
            self._current_form = {
                "action": urljoin(self.base_url, attrs_dict.get("action", "")),
                "method": attrs_dict.get("method", "GET").upper(),
                "fields": []
            }
        elif tag == "input" and self._current_form:
            name = attrs_dict.get("name", "")
            if name:
                self._current_form["fields"].append({
                    "name": name,
                    "type": attrs_dict.get("type", "text"),
                    "value": attrs_dict.get("value", "")
                })
        elif tag == "textarea" and self._current_form:
            name = attrs_dict.get("name", "")
            if name:
                self._current_form["fields"].append({"name": name, "type": "textarea", "value": ""})
        elif tag == "select" and self._current_form:
            name = attrs_dict.get("name", "")
            if name:
                self._current_form["fields"].append({"name": name, "type": "select", "value": ""})
        elif tag == "script":
            src = attrs_dict.get("src", "")
            if src:
                self.scripts.append(urljoin(self.base_url, src))
            self._in_script = True

    def handle_endtag(self, tag):
        if tag == "form" and self._current_form:
            if self._current_form["fields"]:
                self.forms.append(self._current_form)
            self._current_form = None
        elif tag == "script":
            self._in_script = False


# ========================= 入口点数据结构 =========================
class VulnPoint:
    def __init__(self, url, method="GET", param="", param_type="",
                 value_type="", reflect=False, suspected_risk=None,
                 risk_level="LOW", reason="", verify_payload=None):
        self.url = url
        self.method = method
        self.param = param
        self.param_type = param_type
        self.value_type = value_type
        self.reflect = reflect
        self.suspected_risk = suspected_risk or []
        self.risk_level = risk_level
        self.reason = reason
        self.verify_payload = verify_payload  # 可直接用于 exploit_verify 的测试载荷信息

    def to_dict(self):
        return {
            "url": self.url,
            "method": self.method,
            "param": self.param,
            "type": self.param_type,
            "value_type": self.value_type,
            "reflect": self.reflect,
            "suspected_risk": self.suspected_risk,
            "risk_level": self.risk_level,
            "reason": self.reason,
            "verify_payload": self.verify_payload
        }


# ========================= 主技能类 =========================
class VulnPointDetectSkill(BaseSkill):
    name = "vuln_point_detect"
    description = (
        "精准攻击面探测：反射检测（多编码）、JSON参数提取、动态路径风险细化、API发现。"
        "输出可直接用于漏洞验证技能。"
    )
    version = "2.1.0"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": {"type": "string", "description": "目标 URL 或域名"},
                        "depth": {"type": "integer", "default": 1, "minimum": 0, "maximum": 2},
                        "output_format": {"type": "string", "enum": ["json", "table", "summary"], "default": "summary"},
                        "proxy": {"type": "string", "description": "HTTP 代理如 http://127.0.0.1:8080"}
                    },
                    "required": ["target"]
                }
            }
        }

    async def execute(self, target: str, depth: int = 1,
                      output_format: str = "summary", proxy: str = None) -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(target, str):
                target = str(target)
            if not isinstance(depth, int):
                try:
                    depth = int(depth)
                except (ValueError, TypeError):
                    depth = 1
            if not isinstance(output_format, str):
                output_format = str(output_format) if output_format else "summary"

            target_url = self._normalize_url(target)
            domain = urlparse(target_url).netloc
            if not domain:
                return SkillResult.fail(f"无法解析域名: {target}")

            connector = aiohttp.TCPConnector(ssl=False, limit=MAX_CONCURRENT)
            timeout = aiohttp.ClientTimeout(total=10)
            session = aiohttp.ClientSession(connector=connector, timeout=timeout)
            # 并发控制信号量
            sem = asyncio.Semaphore(MAX_CONCURRENT)

            all_points: List[VulnPoint] = []
            visited = set()

            try:
                # 首页抓取
                home_content, home_headers = await self._fetch(session, target_url, sem)
                if home_content is None:
                    return SkillResult.fail(f"无法访问 {target_url}")
                visited.add(target_url)
                extractor = HtmlFormExtractor(target_url)
                extractor.feed(home_content)

                # 分析首页入口
                await self._analyze_params(session, target_url, extractor.links, home_content, all_points, sem)
                self._analyze_forms(target_url, extractor.forms, all_points)
                await self._analyze_headers(session, target_url, home_headers, all_points, sem)
                # CORS + Host头检测
                cors_point = await self._check_cors(session, target_url, sem)
                if cors_point:
                    all_points.append(cors_point)
                host_point = await self._check_host_header(session, target_url, sem)
                if host_point:
                    all_points.append(host_point)
                self._extract_api_from_content(home_content, domain, all_points)
                self._extract_json_params(home_content, domain, all_points)
                await self._analyze_dynamic(session, target_url, extractor.links, all_points, sem)
                self._analyze_auth(extractor.links, all_points)

                # depth >= 1 时爬取子页面（最多 15 个）
                if depth >= 1:
                    links_to_fetch = [l for l in extractor.links if self._same_domain(l, domain) and l not in visited][:15]
                    tasks = [self._fetch(session, link, sem) for link in links_to_fetch]
                    results = await asyncio.gather(*tasks, return_exceptions=True)
                    for link, res in zip(links_to_fetch, results):
                        if isinstance(res, Exception) or res[0] is None:
                            continue
                        content, headers = res
                        visited.add(link)
                        sub_ext = HtmlFormExtractor(link)
                        sub_ext.feed(content)
                        await self._analyze_params(session, link, sub_ext.links, content, all_points, sem)
                        self._analyze_forms(link, sub_ext.forms, all_points)
                        cors_point = await self._check_cors(session, link, sem)
                        if cors_point:
                            all_points.append(cors_point)
                        self._extract_api_from_content(content, domain, all_points)
                        self._extract_json_params(content, domain, all_points)
                        await self._analyze_dynamic(session, link, sub_ext.links, all_points, sem)
                        self._analyze_auth(sub_ext.links, all_points)

                all_points = self._dedup(all_points)
                risk_summary = self._summarize(all_points)
                output = self._format(all_points, risk_summary, target_url, output_format)
                return SkillResult.ok({"output": output, "entry_points": [p.to_dict() for p in all_points]})

            finally:
                await session.close()

        except Exception as e:
            return SkillResult.fail(f"探测失败: {type(e).__name__}: {e}")

    # ===================== 内部辅助方法 =====================
    def _normalize_url(self, target: str) -> str:
        if not target.startswith(("http://", "https://")):
            return "https://" + target
        return target

    async def _fetch(self, session: aiohttp.ClientSession, url: str, sem: asyncio.Semaphore) -> Tuple[Optional[str], Optional[dict]]:
        """带重试和并发控制的请求"""
        async with sem:
            for attempt in range(2):  # 最多重试1次
                try:
                    headers = {
                        "User-Agent": random.choice(UA_POOL),
                        "Accept": "text/html,application/xhtml+xml,*/*"
                    }
                    async with session.get(url, headers=headers, allow_redirects=True) as resp:
                        return await resp.text(errors="replace"), dict(resp.headers)
                except Exception:
                    if attempt == 1:
                        return None, None
                    await asyncio.sleep(1)
        return None, None

    # ---------- 反射检测（多编码尝试）----------
    async def _check_reflect(self, session, url, param, method="GET", sem=None) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        尝试不同编码发送标记，返回 (是否反射, 测试载荷原值, 编码方式)
        增加 sem 参数以控制并发
        """
        if sem is None:
            sem = asyncio.Semaphore(MAX_CONCURRENT)
        marker = _rand_marker()
        # 尝试无编码和URL编码
        for encoding in ["none", "url"]:
            payload = marker
            if encoding == "url":
                payload = urllib.parse.quote(marker)
            if method == "GET":
                parsed = list(urllib.parse.urlparse(url))
                qs = dict(urllib.parse.parse_qsl(parsed[4]))
                qs[param] = payload
                parsed[4] = urllib.parse.urlencode(qs)
                test_url = urllib.parse.urlunparse(parsed)
                try:
                    async with sem:
                        async with session.get(test_url, headers={"User-Agent": random.choice(UA_POOL)}, ssl=False) as resp:
                            body = await resp.text(errors="replace")
                            if marker in body:
                                return True, marker, encoding
                except Exception:
                    continue
            else:
                data = urllib.parse.urlencode({param: payload}).encode()
                headers = {"Content-Type": "application/x-www-form-urlencoded"}
                try:
                    async with sem:
                        async with session.post(url, data=data, headers=headers, ssl=False) as resp:
                            body = await resp.text(errors="replace")
                            if marker in body:
                                return True, marker, encoding
                except Exception:
                    continue
        return False, None, None

    # ---------- URL 参数分析（带反射检测）----------
    async def _analyze_params(self, session, page_url, links, content, points, sem):
        seen = set()
        for link in links:
            parsed = urlparse(link)
            qs = parse_qs(parsed.query)
            for pname, vals in qs.items():
                key = (parsed.path, pname)
                if key in seen:
                    continue
                seen.add(key)
                val = vals[0] if vals else ""
                # 真实反射检测（多编码）
                reflect, marker, enc = await self._check_reflect(session, link, pname, "GET", sem)
                risks = self._infer_risks(pname, val, reflect)
                risk = self._risk_level(risks, reflect)
                verify_payload = {"marker": marker, "encoding": enc} if reflect else None
                points.append(VulnPoint(
                    url=link, method="GET", param=pname, param_type="URL参数",
                    value_type=self._value_type(val), reflect=reflect,
                    suspected_risk=risks, risk_level=risk,
                    reason=f"参数 '{pname}' 回显={reflect}",
                    verify_payload=verify_payload
                ))

    # ---------- 表单 ----------
    def _analyze_forms(self, page_url, forms, points):
        for form in forms:
            action = form["action"] or page_url
            method = form["method"]
            for field in form["fields"]:
                name = field["name"]
                ftype = field["type"]
                if ftype == "file":
                    risks = ["任意文件上传"]
                    level = "CRITICAL"
                elif ftype == "hidden":
                    risks = ["参数篡改", "越权"]
                    level = "MEDIUM"
                else:
                    risks = self._infer_risks(name, field.get("value", ""), False)
                    level = self._risk_level(risks, False)
                points.append(VulnPoint(
                    url=action, method=method, param=name, param_type="POST Body",
                    value_type=ftype, reflect=False, suspected_risk=risks,
                    risk_level=level,
                    reason=f"表单字段 (type={ftype})"
                ))

    # ---------- 请求头验证（发送无害标记）----------
    async def _analyze_headers(self, session, page_url, headers, points, sem):
        probes = {
            "X-Forwarded-For": ("127.0.0.1", ["SSRF", "IP欺骗"]),
            "X-Real-IP": ("127.0.0.1", ["SSRF"]),
            "Referer": ("http://evil.com", ["CSRF", "日志注入"]),
            "User-Agent": ("TestAgent/1.0", ["SQL注入", "日志注入"]),
        }
        for hdr, (test_val, risks) in probes.items():
            marker = _rand_marker()
            try:
                async with sem:
                    async with session.get(page_url, headers={hdr: marker, "User-Agent": random.choice(UA_POOL)}) as resp:
                        body = await resp.text(errors="replace")
                        if marker in body:
                            points.append(VulnPoint(
                                url=page_url, method="GET", param=hdr,
                                param_type="请求头", value_type="字符串",
                                reflect=True, suspected_risk=risks,
                                risk_level="HIGH" if "SSRF" in risks else "MEDIUM",
                                reason=f"请求头 {hdr} 回显标记"
                            ))
            except Exception:
                pass

    # ---------- CORS 检测 ----------
    async def _check_cors(self, session, url, sem) -> Optional[VulnPoint]:
        """CORS配置错误检测：发送 Origin: https://evil.com 检查ACAO头"""
        headers = {
            "Origin": "https://evil.com",
            "User-Agent": random.choice(UA_POOL),
        }
        try:
            async with sem:
                async with session.get(url, headers=headers, ssl=False) as resp:
                    acao = resp.headers.get("Access-Control-Allow-Origin", "")
                    if acao == "*" or "evil.com" in acao:
                        creds = resp.headers.get("Access-Control-Allow-Credentials", "false")
                        level = "CRITICAL" if creds == "true" else "HIGH"
                        return VulnPoint(
                            url=url, method="GET", param="Origin",
                            param_type="CORS", value_type="请求头",
                            reflect=False,
                            suspected_risk=["CORS配置错误", "跨域信息泄露"],
                            risk_level=level,
                            reason=f"Access-Control-Allow-Origin: {acao}, Credentials: {creds}"
                        )
        except Exception:
            pass
        return None

    # ---------- Host 头注入检测 ----------
    async def _check_host_header(self, session, url, sem) -> Optional[VulnPoint]:
        """Host头注入检测：修改Host头观察是否在响应中回显或影响跳转"""
        marker = _rand_marker()
        headers = {
            "Host": f"{marker}.evil.com",
            "User-Agent": random.choice(UA_POOL),
        }
        try:
            async with sem:
                async with session.get(url, headers=headers, ssl=False, allow_redirects=False) as resp:
                    body = await resp.text(errors="replace")
                    location = resp.headers.get("Location", "")
                    if marker in body:
                        return VulnPoint(
                            url=url, method="GET", param="Host",
                            param_type="请求头", value_type="字符串",
                            reflect=True, suspected_risk=["Host头注入", "缓存投毒", "密码重置劫持"],
                            risk_level="HIGH",
                            reason=f"Host头值在响应体中回显"
                        )
                    if marker in location:
                        return VulnPoint(
                            url=url, method="GET", param="Host",
                            param_type="请求头", value_type="字符串",
                            reflect=False, suspected_risk=["Host头注入", "开放重定向"],
                            risk_level="CRITICAL",
                            reason=f"Host头影响302跳转Location: {location[:100]}"
                        )
                    # 检查资源引用
                    if body and marker in body.lower():
                        return VulnPoint(
                            url=url, method="GET", param="Host",
                            param_type="请求头", value_type="字符串",
                            reflect=True, suspected_risk=["Host头注入", "缓存投毒"],
                            risk_level="MEDIUM",
                            reason=f"Host头影响资源引用"
                        )
        except Exception:
            pass
        return None

    # ---------- API 提取（更精准）----------
    def _extract_api_from_content(self, content: str, domain: str, points: List[VulnPoint]):
        patterns = [
            r'(?:["\'])(/[a-zA-Z][a-zA-Z0-9_/]*(?:api|v[12]|rest|graphql)[^\s"\']*)',
            r'(?:["\'])(/(?:api|v1|v2|rest|graphql)/[^\s"\']+)',
        ]
        seen = set()
        for pat in patterns:
            for m in re.finditer(pat, content):
                path = m.group(1)
                if any(ext in path for ext in ['.js', '.css', '.png', '.jpg']):
                    continue
                if domain in path or not path.startswith('/'):
                    continue
                full = f"https://{domain}{path}"
                if full in seen:
                    continue
                seen.add(full)
                points.append(VulnPoint(
                    url=full, method="GET", param="", param_type="API端点",
                    value_type="JSON", reflect=False,
                    suspected_risk=["未授权访问", "API信息泄露"],
                    risk_level="HIGH",
                    reason=f"API 端点: {path}"
                ))

    # ---------- JSON 参数提取 ----------
    def _extract_json_params(self, content: str, domain: str, points: List[VulnPoint]):
        """从 JS 代码中提取 POST 请求的参数（fetch/axios）"""
        # 匹配 fetch/axios 的 URL 和 body
        fetch_pattern = r'fetch\s*\(\s*["\']([^"\']+)["\']\s*,\s*\{[^}]*body:\s*JSON\.stringify\s*\(\s*(\{[^}]+\})'
        for m in re.finditer(fetch_pattern, content):
            url_path = m.group(1)
            json_body = m.group(2)
            # 简单提取键名
            keys = re.findall(r'["\']([a-zA-Z_][a-zA-Z0-9_]*)["\']\s*:', json_body)
            full_url = urllib.parse.urljoin(f"https://{domain}", url_path)
            for key in keys:
                points.append(VulnPoint(
                    url=full_url, method="POST", param=key,
                    param_type="API JSON参数", value_type="JSON",
                    reflect=False, suspected_risk=["参数篡改", "SQL注入", "越权"],
                    risk_level="HIGH",
                    reason=f"来自 fetch/axios 请求参数"
                ))
        # 匹配 axios.post('url', {key: value}) 简化情况
        axios_pattern = r'axios\.(?:post|put|patch)\s*\(\s*["\']([^"\']+)["\']\s*,\s*(\{[^}]+\})'
        for m in re.finditer(axios_pattern, content):
            url_path = m.group(1)
            json_body = m.group(2)
            keys = re.findall(r'["\']([a-zA-Z_][a-zA-Z0-9_]*)["\']\s*:', json_body)
            full_url = urllib.parse.urljoin(f"https://{domain}", url_path)
            for key in keys:
                points.append(VulnPoint(
                    url=full_url, method="POST", param=key,
                    param_type="API JSON参数", value_type="JSON",
                    reflect=False, suspected_risk=["参数篡改", "SQL注入", "越权"],
                    risk_level="HIGH",
                    reason=f"来自 axios 请求参数"
                ))

    # ---------- 动态路径（轻量测试 + 细化风险）----------
    async def _analyze_dynamic(self, session, page_url, links, points, sem):
        keywords = {
            "file": "任意文件读取/下载",
            "download": "任意文件下载",
            "load": "文件包含/SSRF",
            "page": "文件包含",
            "path": "路径遍历",
            "template": "SSTI",
            "include": "文件包含",
            "redirect": "开放重定向/SSRF",
            "url": "SSRF",
            "proxy": "SSRF",
            "image": "SSRF/任意文件读取",
            "img": "SSRF/任意文件读取",
            "src": "SSRF/任意文件读取",
        }
        seen = set()
        for link in links:
            parsed = urlparse(link)
            qs = parse_qs(parsed.query)
            for pname, vals in qs.items():
                name_lower = pname.lower()
                if any(kw in name_lower for kw in keywords):
                    key = (parsed.path, pname)
                    if key in seen:
                        continue
                    seen.add(key)
                    val = vals[0] if vals else ""
                    # 细化风险
                    risks = []
                    if val.startswith(("http://", "https://")):
                        risks = ["SSRF", "开放重定向"]
                    elif ".." in val or val.startswith("/"):
                        risks = ["路径遍历"]
                    elif any(ext in val.lower() for ext in [".php", ".asp", ".jsp", ".aspx"]):
                        risks = ["文件包含"]
                    elif any(ext in val.lower() for ext in [".pdf", ".doc", ".zip", ".tar"]):
                        risks = ["任意文件下载"]
                    else:
                        # 按参数名默认风险
                        risk_str = keywords.get(name_lower, "动态文件操作")
                        risks = risk_str.split("/")
                    risks = list(set(risks))
                    level = "CRITICAL" if any(r in risks for r in ["SSRF","路径遍历","文件包含","任意文件读取"]) else "HIGH"

                    # 可选：轻量错误探测（仅对路径/文件类尝试）
                    probe_positive = await self._lightweight_path_probe(session, link, pname, sem)
                    if probe_positive:
                        reason = f"动态路径参数 '{pname}' 触发错误回显，疑似存在文件包含/路径遍历"
                        if "文件包含" not in risks:
                            risks.append("文件包含")
                        level = "CRITICAL"
                    else:
                        reason = f"疑似动态文件/路径操作参数 '{pname}'"

                    points.append(VulnPoint(
                        url=link, method="GET", param=pname,
                        param_type="动态路径", value_type=self._value_type(val),
                        reflect=False, suspected_risk=risks,
                        risk_level=level,
                        reason=reason,
                        verify_payload=None
                    ))

    async def _lightweight_path_probe(self, session, url, param, sem):
        """发送无害路径参数，观察错误回显，不读取任何系统文件"""
        test_value = _rand_marker() + ".txt"
        parsed = list(urllib.parse.urlparse(url))
        qs = dict(urllib.parse.parse_qsl(parsed[4]))
        qs[param] = test_value
        parsed[4] = urllib.parse.urlencode(qs)
        probe_url = urllib.parse.urlunparse(parsed)
        try:
            async with sem:
                async with session.get(probe_url, headers={"User-Agent": random.choice(UA_POOL)}, ssl=False) as resp:
                    body = await resp.text(errors="replace")
                    # 常见文件包含/读取错误特征
                    if any(err in body for err in ["failed to open stream", "No such file", "Warning: include",
                                                   "require_once", "include_once", "Exception"]):
                        return True
        except Exception:
            pass
        return False

    # ---------- 认证/敏感路径 ----------
    def _analyze_auth(self, links, points):
        sensitive = [
            ("admin", "后台管理", "CRITICAL"),
            ("dashboard", "仪表盘", "HIGH"),
            ("swagger", "API文档", "HIGH"),
            ("graphql", "GraphQL", "HIGH"),
            ("config", "配置文件", "HIGH"),
            ("backup", "备份文件", "HIGH"),
            ("debug", "调试页面", "MEDIUM"),
        ]
        seen = set()
        for link in links:
            path = urlparse(link).path.lower()
            for kw, desc, level in sensitive:
                if kw in path and (path, kw) not in seen:
                    seen.add((path, kw))
                    points.append(VulnPoint(
                        url=link, method="GET", param="", param_type="敏感路径",
                        value_type="路径", reflect=False,
                        suspected_risk=["未授权访问", "信息泄露"],
                        risk_level=level, reason=f"包含关键字 '{kw}' ({desc})"
                    ))

    # ---------- 辅助函数 ----------
    def _same_domain(self, url, domain):
        try:
            return urlparse(url).netloc == domain
        except:
            return False

    def _value_type(self, val):
        if not val:
            return "空"
        if val.isdigit():
            return "数字"
        if val.startswith("http"):
            return "URL"
        if "/" in val:
            return "路径"
        if re.match(r'^[a-f0-9]{32,}$', val):
            return "Hash"
        return "字符串"

    def _infer_risks(self, name, val, reflect):
        risks = set()
        name_lower = name.lower()
        if "id" in name_lower:
            risks.add("SQL注入")
            risks.add("IDOR")
        if "file" in name_lower or "path" in name_lower:
            risks.add("文件包含")
        if "url" in name_lower or "redirect" in name_lower:
            risks.add("SSRF")
        if "search" in name_lower or "q" in name_lower:
            risks.add("SQL注入")
        if "cmd" in name_lower or "exec" in name_lower:
            risks.add("命令注入")
        if reflect:
            risks.add("反射型XSS")
        if not risks:
            risks.add("通用参数")
        return list(risks)[:4]

    def _risk_level(self, risks, reflect):
        high = {"命令注入", "代码执行", "任意文件上传", "SSRF", "路径遍历", "文件包含"}
        if reflect and "反射型XSS" in risks:
            return "HIGH"
        if any(r in high for r in risks):
            return "CRITICAL"
        return "MEDIUM"

    def _dedup(self, points):
        seen = set()
        unique = []
        for p in points:
            key = (p.url, p.param, p.param_type)
            if key not in seen:
                seen.add(key)
                unique.append(p)
        return unique

    def _summarize(self, points):
        summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for p in points:
            summary[p.risk_level] = summary.get(p.risk_level, 0) + 1
        return summary

    def _format(self, points, summary, target, fmt):
        if fmt == "json":
            result = {
                "target": target,
                "total": len(points),
                "risk_summary": summary,
                "entry_points": [p.to_dict() for p in points]
            }
            # 如果未发现任何入口点，添加警告信息
            if len(points) == 0:
                result["warning"] = "未发现任何入口点，可能原因：目标无法访问、使用了WAF保护、或页面内容为空"
            return json.dumps(result, ensure_ascii=False, indent=2)
        elif fmt == "table":
            lines = [f"目标: {target}  总入口: {len(points)}"]
            if len(points) == 0:
                lines.append("")
                lines.append("⚠️ 警告：未发现任何入口点")
                lines.append("   可能原因：")
                lines.append("   1. 目标无法访问")
                lines.append("   2. 目标使用了WAF保护")
                lines.append("   3. 页面内容为空或被混淆")
                lines.append("   建议：检查目标是否正确，或尝试其他扫描方法")
            else:
                for p in sorted(points, key=lambda x: {"CRITICAL":0,"HIGH":1,"MEDIUM":2}.get(x.risk_level,99)):
                    lines.append(f"[{p.risk_level}] {p.method} {p.url} | 参数={p.param} | 风险={','.join(p.suspected_risk)}")
                    if p.verify_payload:
                        lines.append(f"  -> 验证载荷: {json.dumps(p.verify_payload, ensure_ascii=False)}")
            return "\n".join(lines)
        else:
            if len(points) == 0:
                return f"⚠️ 探测完成：未发现任何入口点。可能原因：目标无法访问、使用了WAF保护、或页面内容为空。"
            return f"✅ 探测完成：共 {len(points)} 个入口点 (🔴{summary['CRITICAL']} 🟠{summary['HIGH']} 🟡{summary['MEDIUM']})，详见JSON/table。"