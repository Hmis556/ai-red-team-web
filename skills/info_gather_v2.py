"""
增强信息收集技能 - info_gather_v2
Web 指纹识别 / API Schema 提取 / GraphQL 内省 / .git 泄露检测 / 云存储枚举 / crt.sh / WHOIS
遵循最小化原则：每种检测仅 1-2 次请求
"""
import re
import json
import ssl
import asyncio
import urllib.parse
import urllib.request
import urllib.error
from typing import Optional, Dict, List, Any, Tuple, Set
from urllib.parse import urljoin, urlparse

from framework.skill_base import BaseSkill, SkillResult
from skills.lib.osint_search import PassiveDNSCollector, URLScanSearch, CommonCrawlSearch, WaybackMachine


# ============================================================
# 工具函数
# ============================================================

SSL_CTX = None

def _get_ssl_ctx():
    global SSL_CTX
    if SSL_CTX is None:
        SSL_CTX = ssl.create_default_context()
        SSL_CTX.check_hostname = False
        SSL_CTX.verify_mode = ssl.CERT_NONE
    return SSL_CTX


async def _fetch(url: str, timeout: int = 10) -> Tuple[Optional[str], int, dict]:
    """异步 HTTP GET"""
    import aiohttp
    try:
        timeout_obj = aiohttp.ClientTimeout(total=timeout)
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/125.0",
        }
        async with aiohttp.ClientSession(timeout=timeout_obj) as session:
            async with session.get(url, headers=headers, ssl=False, allow_redirects=True) as resp:
                body = await resp.text(errors="replace")
                return body, resp.status, dict(resp.headers)
    except Exception:
        return None, 0, {}


def _run_in_executor(func, *args):
    """在线程池中执行同步函数"""
    loop = asyncio.get_event_loop()
    return loop.run_in_executor(None, func, *args)


# ============================================================
# Web 指纹识别
# ============================================================

class WebFingerprint:
    """Web 技术栈识别：响应头 + HTML Meta + JS 特征"""

    CMS_PATTERNS = {
        "WordPress": [r'wp-content/', r'wp-includes/', r'wordpress'],
        "Drupal": [r'Drupal\.settings', r'drupal\.org'],
        "Joomla": [r'joomla!', r'com_content'],
        "ThinkPHP": [r'ThinkPHP', r'think_template', r'/thinkphp/'],
        "Laravel": [r'laravel_session', r'XSRF-TOKEN'],
        "Spring Boot": [r'Whitelabel Error Page', r'org\.springframework'],
        "Django": [r'csrftoken', r'django\.', r'__debug__'],
        "Flask": [r'flask', r'werkzeug'],
        "Express": [r'x-powered-by.*express', r'express'],
        "Next.js": [r'/_next/', r'__NEXT_DATA__'],
        "Nuxt.js": [r'__NUXT__', r'/_nuxt/'],
        "Vue.js": [r'vue\.js', r'vue-router', r'__vue__'],
        "React": [r'react\.js', r'react-dom', r'react\.development'],
        "jQuery": [r'jquery[.-]?\d?\.?\d?\.?\d?\.min\.js'],
        "Bootstrap": [r'bootstrap\.min\.css', r'bootstrap\.min\.js'],
        "Yii": [r'yii\.', r'YII_DEBUG'],
    }

    SERVER_PATTERNS = {
        "Nginx": [r'nginx'],
        "Apache": [r'apache', r'Apache/'],
        "IIS": [r'iis', r'Microsoft-IIS'],
        "Tomcat": [r'tomcat', r'Apache-Coyote'],
        "Cloudflare": [r'cloudflare', r'__cfduid'],
        "Varnish": [r'varnish', r'X-Varnish'],
    }

    @staticmethod
    def analyze(body: str, headers: dict, url: str) -> List[str]:
        findings = []
        body_lower = body[:10000].lower()

        # 响应头分析
        server = headers.get("Server", "")
        powered = headers.get("X-Powered-By", "")
        if server:
            findings.append(f"Server: {server}")
        if powered:
            findings.append(f"X-Powered-By: {powered}")

        # CMS/WAF 匹配
        for name, patterns in {**WebFingerprint.CMS_PATTERNS, **WebFingerprint.SERVER_PATTERNS}.items():
            for pattern in patterns:
                if re.search(pattern, body_lower, re.IGNORECASE):
                    findings.append(f"检测到 {name}")
                    break

        # Set-Cookie 分析
        set_cookie = headers.get("Set-Cookie", "")
        cookie_markers = {
            "PHPSESSID": "PHP", "JSESSIONID": "Java/JSP", "ASP.NET_SessionId": "ASP.NET",
            "laravel_session": "Laravel", "wordpress": "WordPress",
        }
        for marker, tech in cookie_markers.items():
            if marker.lower() in set_cookie.lower():
                findings.append(f"Cookie 标记 {tech}")

        # 安全头分析
        sec_headers = [
            "Content-Security-Policy", "Strict-Transport-Security",
            "X-Frame-Options", "X-Content-Type-Options", "X-XSS-Protection",
        ]
        missing = [h for h in sec_headers if h not in headers and h.lower() not in {k.lower() for k in headers}]
        if missing:
            findings.append(f"缺失安全头: {', '.join(missing[:3])}")

        return findings


# ============================================================
# API Schema 提取
# ============================================================

class ApiSchemaExtractor:
    """检测并提取 Swagger/OpenAPI/GraphQL 端点"""

    DISCOVERY_PATHS = [
        "/swagger.json", "/swagger/v1/swagger.json", "/api/swagger.json",
        "/openapi.json", "/api/openapi.json", "/v2/api-docs", "/v3/api-docs",
        "/api-docs", "/api-docs.json", "/swagger-ui.html", "/api/swagger-ui.html",
        "/graphql", "/api/graphql", "/gql",
    ]

    @staticmethod
    async def extract(base_url: str) -> Dict:
        result = {"swagger": [], "graphql": False, "api_endpoints": []}

        for path in ApiSchemaExtractor.DISCOVERY_PATHS[:8]:  # 最多探测 8 个路径
            test_url = urljoin(base_url, path)
            body, status, headers = await _fetch(test_url, timeout=5)
            if not body or status >= 500:
                continue

            if status == 200:
                if "swagger" in body[:200].lower() or '"openapi"' in body[:200]:
                    result["swagger"].append(test_url)
                    # 尝试提取端点数量
                    try:
                        schema = json.loads(body)
                        paths = schema.get("paths", {})
                        for ep_path, methods in paths.items():
                            for m in methods:
                                result["api_endpoints"].append(f"{m.upper()} {ep_path}")
                    except Exception:
                        pass
                elif '"data"' in body[:100] and '"__schema"' in body:
                    result["graphql"] = True
            elif status == 405 and "graphql" in path:  # Method Not Allowed 也是 GraphQL 标志
                result["graphql"] = True

        return result


# ============================================================
# GraphQL 内省
# ============================================================

class GraphqlIntrospect:
    """GraphQL 内省查询"""

    INTROSPECT_QUERY = (
        "query IntrospectionQuery{__schema{queryType{name}types{name kind description "
        "fields{name description args{name type{name kind ofType{name kind}}}type{name kind ofType{name kind}}}}}}"
    )

    @staticmethod
    async def introspect(url: str) -> Optional[Dict]:
        import aiohttp
        try:
            payload = json.dumps({"query": GraphqlIntrospect.INTROSPECT_QUERY})
            headers = {"Content-Type": "application/json"}
            timeout = aiohttp.ClientTimeout(total=10)
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.post(url, data=payload, headers=headers, ssl=False) as resp:
                    body = await resp.text(errors="replace")
                    data = json.loads(body)
                    if "data" in data and "__schema" in data["data"]:
                        schema = data["data"]["__schema"]
                        types = schema.get("types", [])
                        queries = [t for t in types if t.get("kind") == "OBJECT" and not t["name"].startswith("__")]
                        return {
                            "endpoint": url,
                            "type_count": len(types),
                            "query_types": [t["name"] for t in queries],
                            "mutation_types": [t["name"] for t in types if t.get("kind") == "MUTATION"],
                        }
        except Exception:
            pass
        return None


# ============================================================
# .git 泄露检测
# ============================================================

class GitLeakDetector:
    """检测 .git / .env / 备份文件泄露"""

    SENSITIVE_PATHS = [
        ("/.git/HEAD", "Git仓库泄露", "ref:"),
        ("/.env", "环境变量泄露", "="),
        ("/.env.example", "环境变量模板泄露", "="),
        ("/.DS_Store", "macOS文件泄露", ""),
        ("/config.yml", "配置文件泄露", ":"),
        ("/wp-config.php.bak", "WordPress配置备份", "DB_"),
        ("/config.php.bak", "PHP配置备份", "<?php"),
        ("/database.yml", "数据库配置泄露", "adapter:"),
        ("/docker-compose.yml", "Docker配置泄露", "services:"),
        ("/package.json", "Node.js依赖", '"name"'),
        ("/composer.json", "PHP依赖", '"require"'),
        ("/robots.txt", "爬虫规则", ""),
        ("/sitemap.xml", "站点地图", ""),
    ]

    @staticmethod
    async def detect(base_url: str) -> List[Dict]:
        findings = []
        for path, desc, signature in GitLeakDetector.SENSITIVE_PATHS:
            test_url = urljoin(base_url, path)
            body, status, _ = await _fetch(test_url, timeout=5)
            if body and status == 200:
                if not signature or signature.lower() in body[:200].lower():
                    findings.append({
                        "url": test_url,
                        "type": desc,
                        "size": len(body),
                        "preview": body[:120].replace("\n", " "),
                    })
        return findings


# ============================================================
# 云存储枚举
# ============================================================

class CloudStorageChecker:
    """云存储公开访问检测"""

    @staticmethod
    async def check(domain: str) -> List[Dict]:
        findings = []
        # S3 bucket 格式
        s3_names = [domain.replace(".", "-"), domain.split(".")[0]]
        for name in s3_names[:1]:  # 每个域名只测 1 个
            s3_url = f"https://{name}.s3.amazonaws.com"
            body, status, _ = await _fetch(s3_url, timeout=5)
            if body and status in (200, 403):
                findings.append({
                    "type": "AWS S3 Bucket",
                    "url": s3_url,
                    "status": status,
                    "public": status == 200,
                })

        # Azure Blob
        azure_url = f"https://{domain.split('.')[0]}.blob.core.windows.net"
        body, status, _ = await _fetch(azure_url, timeout=5)
        if status in (200, 403, 404):
            findings.append({
                "type": "Azure Blob",
                "url": azure_url,
                "status": status,
            })

        return findings


# ============================================================
# crt.sh 证书透明度日志
# ============================================================

class CrtShQuery:
    """crt.sh 证书透明度日志查询（补充子域名发现）"""

    @staticmethod
    async def query(domain: str) -> List[str]:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        try:
            body, status, _ = await _fetch(url, timeout=15)
            if body and status == 200:
                data = json.loads(body)
                subdomains = set()
                for entry in data:
                    names = entry.get("name_value", "").split("\n")
                    for name in names:
                        name = name.strip().lower().lstrip("*.")
                        if name.endswith(domain) and name != domain:
                            subdomains.add(name)
                return sorted(subdomains)
        except Exception:
            pass
        return []


# ============================================================
# WHOIS / ICP 备案查询
# ============================================================

class DomainWhois:
    """WHOIS 信息查询"""

    @staticmethod
    async def lookup(domain: str) -> Optional[str]:
        # 使用 whois.com 的网页接口（无需 API key）
        try:
            url = f"https://www.whois.com/whois/{domain}"
            body, status, _ = await _fetch(url, timeout=10)
            if body and status == 200:
                # 提取关键信息
                info = {}
                for pattern, key in [
                    (r'Registrar:\s*(.+?)(?:\n|<)', '注册商'),
                    (r'Creation Date:\s*(.+?)(?:\n|<)', '创建日期'),
                    (r'Expiry Date:\s*(.+?)(?:\n|<)', '过期日期'),
                    (r'Name Server:\s*(.+?)(?:\n|<)', 'DNS'),
                    (r'Registrant Email:\s*(.+?)(?:\n|<)', '注册邮箱'),
                ]:
                    m = re.search(pattern, body, re.IGNORECASE)
                    if m:
                        info[key] = m.group(1).strip()
                if info:
                    return "\n".join(f"  {k}: {v}" for k, v in info.items())
        except Exception:
            pass
        return None


# ============================================================
# 被动子域名枚举
# ============================================================

class SubdomainEnumerator:
    """多源被动子域名枚举"""

    @staticmethod
    async def enumerate(domain: str, session: aiohttp.ClientSession = None) -> List[str]:
        should_close = False
        if session is None:
            import aiohttp
            session = aiohttp.ClientSession()
            should_close = True
        try:
            subs = await PassiveDNSCollector.collect_subdomains(domain, session)
            return sorted(subs)[:100]
        finally:
            if should_close:
                await session.close()

    @staticmethod
    async def enumerate_with_detail(domain: str) -> Dict:
        import aiohttp
        connector = aiohttp.TCPConnector(ssl=False, limit=5)
        async with aiohttp.ClientSession(connector=connector) as session:
            subs = await PassiveDNSCollector.collect_subdomains(domain, session)
            us_results = await URLScanSearch.query(domain, session)

        return {
            "subdomains": sorted(subs)[:100],
            "subdomain_count": len(subs),
            "urlscan_records": us_results[:20],
        }


# ============================================================
# 智能资产关联 + 攻击面评分
# ============================================================

class SmartCorrelator:
    """将收集到的信息关联为结构化攻击面并评分"""

    # 高危框架
    HIGH_RISK_FRAMEWORKS = {
        "Shiro": {"score": 90, "tag": "Shiro反序列化RCE"},
        "Fastjson": {"score": 85, "tag": "Fastjson反序列化RCE"},
        "Weblogic": {"score": 90, "tag": "Weblogic反序列化RCE"},
        "Spring Boot": {"score": 70, "tag": "Spring Boot Actuator泄露"},
        "ThinkPHP": {"score": 75, "tag": "ThinkPHP远程执行"},
        "Django": {"score": 40, "tag": "Django已知漏洞"},
        "Struts2": {"score": 90, "tag": "Struts2 RCE"},
        "JBoss": {"score": 85, "tag": "JBoss反序列化"},
    }

    # 敏感端口风险
    SENSITIVE_PORTS = {
        21: {"score": 50, "tag": "FTP匿名访问"},
        22: {"score": 40, "tag": "SSH公网暴露"},
        23: {"score": 60, "tag": "Telnet明文传输"},
        1433: {"score": 60, "tag": "MSSQL公网暴露"},
        1521: {"score": 60, "tag": "Oracle公网暴露"},
        3306: {"score": 70, "tag": "MySQL公网暴露"},
        3389: {"score": 50, "tag": "RDP公网暴露"},
        5432: {"score": 60, "tag": "PostgreSQL公网暴露"},
        6379: {"score": 80, "tag": "Redis未授权访问"},
        27017: {"score": 75, "tag": "MongoDB公网暴露"},
        9200: {"score": 70, "tag": "Elasticsearch公网暴露"},
        11211: {"score": 70, "tag": "Memcached公网暴露"},
    }

    @staticmethod
    def correlate(data: Dict) -> Dict:
        """关联分析入口：输入多源数据，输出结构化资产清单+风险排序"""
        findings = []
        total_score = 0

        # 1. 框架风险
        frameworks = data.get("fingerprints", [])
        for fw in frameworks:
            if fw in SmartCorrelator.HIGH_RISK_FRAMEWORKS:
                risk = SmartCorrelator.HIGH_RISK_FRAMEWORKS[fw]
                findings.append({
                    "type": "高危框架",
                    "name": fw,
                    "score": risk["score"],
                    "tag": risk["tag"],
                })
                total_score += risk["score"]

        # 2. 泄露风险
        leaks = data.get("leaks", [])
        for leak in leaks:
            leak_type = leak.get("type", "")
            base_score = 60
            if "Git" in leak_type:
                base_score = 95
            elif "环境变量" in leak_type:
                base_score = 90
            elif "数据库" in leak_type:
                base_score = 85
            elif "配置" in leak_type:
                base_score = 70
            findings.append({
                "type": "敏感泄露",
                "name": leak_type,
                "url": leak.get("url", ""),
                "score": base_score,
                "tag": leak_type,
            })
            total_score += base_score

        # 3. API 文档未授权
        swagger_urls = data.get("swagger_urls", [])
        for sw in swagger_urls:
            findings.append({
                "type": "API文档泄露",
                "name": "Swagger/OpenAPI",
                "url": sw,
                "score": 70,
                "tag": "API文档未授权访问",
            })
            total_score += 70

        if data.get("graphql"):
            findings.append({
                "type": "API文档泄露",
                "name": "GraphQL",
                "url": data.get("graphql_url", ""),
                "score": 65,
                "tag": "GraphQL端点暴露",
            })
            total_score += 65

        # 4. 云存储风险
        clouds = data.get("cloud_storage", [])
        for c in clouds:
            if c.get("public"):
                findings.append({
                    "type": "云存储公开",
                    "name": f"{c.get('type','')}: {c.get('url','')}",
                    "score": 80,
                    "tag": "云存储可公开访问",
                })
                total_score += 80

        # 5. 端口风险
        open_ports = data.get("open_ports", [])
        for port in open_ports:
            if port in SmartCorrelator.SENSITIVE_PORTS:
                risk = SmartCorrelator.SENSITIVE_PORTS[port]
                findings.append({
                    "type": "敏感端口",
                    "name": f"端口 {port}",
                    "score": risk["score"],
                    "tag": risk["tag"],
                })
                total_score += risk["score"]

        # 6. 缺少安全头
        missing_headers = data.get("missing_security_headers", [])
        if missing_headers:
            findings.append({
                "type": "安全配置",
                "name": f"缺失安全头: {', '.join(missing_headers[:3])}",
                "score": 20,
                "tag": "HTTP安全头缺失",
            })
            total_score += 20

        # 按分数降序排列
        findings.sort(key=lambda x: x["score"], reverse=True)

        # 总体风险评级
        if total_score >= 200:
            risk_level = "CRITICAL"
        elif total_score >= 100:
            risk_level = "HIGH"
        elif total_score >= 50:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        return {
            "risk_level": risk_level,
            "total_score": total_score,
            "findings_count": len(findings),
            "findings": findings,
            "summary": f"风险评级: {risk_level} | 总分: {total_score} | 风险项: {len(findings)}",
        }

    @staticmethod
    def format_report(data: Dict, lines: List[str]) -> List[str]:
        """追加风险评分报告"""
        result = SmartCorrelator.correlate(data)
        lines.append("=" * 60)
        lines.append("  攻击面风险评估")
        lines.append("=" * 60)
        lines.append(f"  风险评级: {result['risk_level']}")
        lines.append(f"  综合评分: {result['total_score']}")
        lines.append(f"  风险项数: {result['findings_count']}")
        lines.append("")
        for f in result["findings"]:
            icon = "🔴" if f["score"] >= 80 else "🟠" if f["score"] >= 50 else "🟡"
            lines.append(f"  {icon} [{f['score']}] {f['tag']}: {f.get('name', '')}")
        lines.append("")
        return lines


# ============================================================
# 增强信息收集技能主类
# ============================================================

class InfoGatherV2Skill(BaseSkill):
    """
    增强信息收集技能 - Web指纹 / API Schema / GraphQL / .git泄露 / 云存储 / crt.sh / WHOIS
    遵循最小化原则：每种检测仅 1-2 次请求
    """
    name = "info_gather_v2"
    description = (
        "增强信息收集：Web技术栈指纹识别、API文档检测(Swagger/GraphQL)、.git/.env泄露、"
        "云存储公开访问、crt.sh/URLScan.io/CommonCrawl多源子域名发现、WHOIS域名注册信息。"
        "每种检测仅 1-2 次最小化请求。"
    )
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": (
                    "增强信息收集：对目标进行指纹识别、API发现、泄露检测、子域名枚举。"
                    "可选模块：fingerprint/Web指纹, api/API文档, graphql/GraphQL内省, "
                    "leak/.git泄露, cloud/云存储, subdomain/多源子域名, urlscan/URLScan.io, "
                    "whois/注册信息, all/全部执行"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "目标 URL 或域名，如 https://example.com 或 example.com"
                        },
                        "module": {
                            "type": "string",
                            "enum": ["all", "fingerprint", "api", "graphql", "leak", "cloud", "subdomain", "urlscan", "whois"],
                            "description": "信息收集模块，all=全部",
                            "default": "all"
                        }
                    },
                    "required": ["target"]
                }
            }
        }

    async def execute(self, target: str, module: str = "all") -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(target, str):
                target = str(target)
            if not isinstance(module, str):
                module = str(module) if module else "all"

            # 标准化 URL
            target = target.strip()
            if not target.startswith(("http://", "https://")):
                base_url = "https://" + target
                domain = target.split("/")[0]
            else:
                base_url = target
                domain = urlparse(target).netloc

            lines = []
            fp = []
            api = {"swagger": [], "graphql": False, "api_endpoints": []}
            leaks = []
            clouds = []

            lines.append("=" * 60)
            lines.append("  增强信息收集报告")
            lines.append("=" * 60)
            lines.append(f"  Target: {base_url}")
            lines.append(f"  Domain: {domain}")
            lines.append(f"  Module: {module}")
            lines.append("")

            # 获取首页
            body, status, headers = await _fetch(base_url)
            if body is None:
                return SkillResult.fail(f"无法访问目标: {base_url}")

            # 1. Web 指纹
            if module in ("all", "fingerprint"):
                lines.append("[1] Web 技术栈指纹")
                lines.append("-" * 40)
                fp = WebFingerprint.analyze(body, headers, base_url)
                if fp:
                    for f in fp:
                        lines.append(f"  • {f}")
                else:
                    lines.append("  未识别到明显指纹特征")
                lines.append("")

            # 2. API Schema
            if module in ("all", "api"):
                lines.append("[2] API 文档检测")
                lines.append("-" * 40)
                api = await ApiSchemaExtractor.extract(base_url)
                if api["swagger"]:
                    lines.append(f"  发现 Swagger/OpenAPI: {', '.join(api['swagger'])}")
                    if api["api_endpoints"]:
                        lines.append(f"  端点 ({len(api['api_endpoints'])} 个):")
                        for ep in api["api_endpoints"][:15]:
                            lines.append(f"    {ep}")
                else:
                    lines.append("  未发现 Swagger/OpenAPI 文档")
                if api["graphql"]:
                    lines.append(f"  发现 GraphQL 端点")
                lines.append("")

            # 3. GraphQL 内省
            if module in ("all", "graphql") and api.get("graphql"):
                lines.append("[3] GraphQL 内省")
                lines.append("-" * 40)
                gql_url = urljoin(base_url, "/graphql")
                schema = await GraphqlIntrospect.introspect(gql_url)
                if schema:
                    lines.append(f"  端点: {schema['endpoint']}")
                    lines.append(f"  类型数: {schema['type_count']}")
                    lines.append(f"  查询类型: {', '.join(schema['query_types'][:10])}")
                else:
                    lines.append("  内省被禁用或需要认证")
                lines.append("")
            elif module == "graphql":
                lines.append("[3] GraphQL 内省")
                gql_url = urljoin(base_url, "/graphql")
                schema = await GraphqlIntrospect.introspect(gql_url)
                if schema:
                    lines.append(f"  端点: {schema['endpoint']}")
                    lines.append(f"  类型数: {schema['type_count']}")
                else:
                    lines.append("  未发现或内省被禁用")
                lines.append("")

            # 4. .git 泄露
            if module in ("all", "leak"):
                lines.append(f"[{len(lines)//3}] 敏感文件泄露检测")
                lines.append("-" * 40)
                leaks = await GitLeakDetector.detect(base_url)
                if leaks:
                    for leak in leaks:
                        icon = "🔴" if leak["type"] in ("Git仓库泄露", "环境变量泄露", "数据库配置泄露") else "🟡"
                        lines.append(f"  {icon} {leak['type']}: {leak['url']} ({leak['size']}B)")
                        lines.append(f"     {leak['preview'][:100]}")
                else:
                    lines.append("  未发现常见敏感文件泄露")
                lines.append("")

            # 5. 云存储
            if module in ("all", "cloud"):
                lines.append(f"[{len(lines)//3}] 云存储检测")
                lines.append("-" * 40)
                clouds = await CloudStorageChecker.check(domain)
                if clouds:
                    for c in clouds:
                        icon = "🔴" if c.get("public") else "🟡"
                        lines.append(f"  {icon} {c['type']}: {c['url']} (status={c['status']})")
                else:
                    lines.append("  未发现公开云存储")
                lines.append("")

            # 6. crt.sh
            if module in ("all", "crtsh"):
                lines.append(f"[{len(lines)//3}] crt.sh 证书透明度日志")
                lines.append("-" * 40)
                subdomains = await CrtShQuery.query(domain)
                if subdomains:
                    lines.append(f"  发现 {len(subdomains)} 个子域名:")
                    for sd in subdomains[:20]:
                        lines.append(f"    • {sd}")
                    if len(subdomains) > 20:
                        lines.append(f"    ... 还有 {len(subdomains)-20} 个")
                else:
                    lines.append("  未查询到证书记录")
                lines.append("")

            # 7. WHOIS
            if module in ("all", "whois"):
                lines.append(f"[{len(lines)//3}] WHOIS 注册信息")
                lines.append("-" * 40)
                whois = await DomainWhois.lookup(domain)
                if whois:
                    lines.append(whois)
                else:
                    lines.append("  无法获取 WHOIS 信息")
                lines.append("")

            # 8. 被动子域名枚举
            if module in ("all", "subdomain"):
                lines.append(f"[{len(lines)//3}] 多源被动子域名枚举")
                lines.append("-" * 40)
                sub_data = await SubdomainEnumerator.enumerate_with_detail(domain)
                if sub_data["subdomains"]:
                    lines.append(f"  发现 {sub_data['subdomain_count']} 个子域名:")
                    for sd in sub_data["subdomains"][:30]:
                        lines.append(f"    • {sd}")
                    if sub_data["subdomain_count"] > 30:
                        lines.append(f"    ... 还有 {sub_data['subdomain_count'] - 30} 个")
                else:
                    lines.append("  未发现子域名")
                lines.append("")

            # 9. URLScan.io
            if module in ("all", "urlscan"):
                lines.append(f"[{len(lines)//3}] URLScan.io 扫描记录")
                lines.append("-" * 40)
                sub_data = await SubdomainEnumerator.enumerate_with_detail(domain)
                if sub_data["urlscan_records"]:
                    for r in sub_data["urlscan_records"]:
                        lines.append(f"  {r.get('url','')} [{r.get('ip','')}] ({r.get('asn','')})")
                else:
                    lines.append("  未查询到记录")
                lines.append("")

            lines.append("=" * 60)

            # 智能关联 + 攻击面评分
            corr_data = {}
            if module in ("all", "fingerprint"):
                corr_data["fingerprints"] = fp if fp else []
                corr_data["missing_security_headers"] = [h for h in ["Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options"] if h not in headers]
            if module in ("all", "leak"):
                corr_data["leaks"] = leaks
            if module in ("all", "api"):
                corr_data["swagger_urls"] = api.get("swagger", [])
                corr_data["graphql"] = api.get("graphql", False)
            if module in ("all", "cloud"):
                corr_data["cloud_storage"] = clouds
            lines = SmartCorrelator.format_report(corr_data, lines)

            # 检查是否所有主要结果都为空
            sub_data = sub_data if 'sub_data' in locals() else {}
            has_fingerprints = fp and len(fp) > 0
            has_leaks = leaks and len(leaks) > 0
            has_api = api.get("swagger") or api.get("graphql")
            has_cloud = clouds and len(clouds) > 0
            has_subdomains = sub_data.get("subdomains") and len(sub_data.get("subdomains", [])) > 0
            
            if not any([has_fingerprints, has_leaks, has_api, has_cloud, has_subdomains]):
                lines.append("")
                lines.append("⚠️ 警告：未发现任何信息收集结果")
                lines.append("   可能原因：")
                lines.append("   1. 目标域名不存在或无法访问")
                lines.append("   2. 网络连接问题")
                lines.append("   3. 目标使用了CDN或WAF保护")
                lines.append("   建议：检查目标是否正确，或尝试其他扫描方法")

            return SkillResult.ok("\n".join(lines))

        except Exception as e:
            return SkillResult.fail(f"信息收集失败: {type(e).__name__}: {e}")
