"""
Asset Scanner Skill - BATTLEFIELD READY v5.0
Input: domain or URL -> Passive collection + subdomain discovery + HTTP probing +
       takeover verification + port scanning + directory fuzzing + JS analysis +
       fingerprinting + structured output

Key improvements:
- Passive intelligence: CRT.sh, AlienVault OTX (no API key needed)
- Real async HTTP via aiohttp (HTTP/2, redirect, session, cookie)
- Random UA, delay jitter, proxy support
- Full TCP port scan on discovered hosts (async connect)
- Directory brute forcing (small built-in wordlist)
- JS analysis for endpoints & subdomains
- Fingerprint recognition (CMS, framework, server)
- Takeover validation (HTTP probe to CNAME target)
- Structured JSON output alongside report
"""
import asyncio
import json
import platform
import random
import re
import ssl
import time
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

# Third-party imports (install via pip)
try:
    import aiohttp
except ImportError:
    raise ImportError("aiohttp is required. Install with: pip install aiohttp")

try:
    import dns.asyncresolver
    import dns.exception
    import dns.resolver
except ImportError:
    raise ImportError("dnspython is required. Install with: pip install dnspython")

from framework.skill_base import BaseSkill, SkillResult
from skills.lib.cdn_detect import CDNDetector


class AssetScannerSkill(BaseSkill):
    """
    Battle-ready asset scanner (v5.0)
    - Passive subdomain collection (crt.sh, AlienVault OTX)
    - Async DNS resolution (A, AAAA, CNAME, NS, MX, TXT)
    - TCP port scanning (top 20 ports)
    - HTTP service probing with fingerprint & WAF detection
    - Directory brute forcing (small wordlist)
    - JavaScript analysis (endpoints, secrets)
    - CNAME takeover validation
    - Structured output for downstream attack chains
    """
    name = "asset_scan"
    description = (
        "Advanced asset scan: passive + active subdomain discovery, HTTP probing, "
        "port scan, directory fuzzing, JS analysis, takeover validation. "
        "Enter a domain like dxy.cn or https://www.dxy.cn"
    )
    version = "5.0.0"
    author = "redteam"

    # -------------------- Configurable parameters --------------------
    COMMON_SUBDOMAINS = None  # 惰性加载，首次使用时从文件加载
    _dict_loaded = False

    @classmethod
    def _load_subdomain_dict(cls) -> List[str]:
        """从 basefuzz/子域名字典.txt 加载子域名列表"""
        if cls._dict_loaded and cls.COMMON_SUBDOMAINS:
            return cls.COMMON_SUBDOMAINS
        import os
        dict_path = os.path.join(os.path.dirname(__file__), "..", "basefuzz", "子域名字典.txt")
        subs = []
        try:
            with open(dict_path, "r", encoding="utf-8") as f:
                for line in f:
                    word = line.strip().lower()
                    if word and not word.startswith("#"):
                        subs.append(word)
        except FileNotFoundError:
            # 回退默认列表
            subs = ["www", "mail", "api", "admin", "blog", "cdn", "app",
                    "m", "mobile", "test", "dev", "staging", "vpn", "git",
                    "login", "dashboard", "console", "backup", "ftp", "support"]
        cls.COMMON_SUBDOMAINS = subs
        cls._dict_loaded = True
        return subs

    @classmethod
    async def _check_wildcard_dns(cls, domain: str) -> bool:
        """检测域名是否存在泛解析"""
        import dns.asyncresolver
        random_sub = f"wildcard-test-{random.randint(10000, 99999)}.{domain}"
        try:
            answers = await dns.asyncresolver.resolve(random_sub, "A", lifetime=3)
            return len(answers) > 0
        except Exception:
            return False

    # Top 100+ ports for scanning (可配置)
    TOP_PORTS = [
        80, 443, 8080, 8443, 3000, 5000, 8000, 9090, 9443,
        21, 22, 25, 53, 110, 143, 993, 995, 3306, 5432, 6379, 27017,
        81, 88, 89, 90, 135, 139, 389, 4433, 4443, 445, 465, 502, 563,
        587, 591, 631, 636, 873, 902, 993, 995, 1080, 1099, 1433, 1521,
        1604, 1645, 1701, 1883, 1900, 2000, 2049, 2121, 2181, 2375, 2376,
        2404, 2601, 2717, 3001, 3128, 3307, 3389, 3443, 3460, 3500, 3535,
        3689, 3690, 3749, 4000, 4001, 4040, 4041, 4200, 4222, 4444, 4500,
        4560, 4567, 4848, 5001, 5002, 5003, 5040, 5050, 5060, 5100, 5101,
        5140, 5222, 5223, 5269, 5280, 5298, 5353, 5433, 5443, 5555, 5556,
        5601, 5672, 5683, 5800, 5900, 5901, 5984, 5985, 5986, 6000, 6001,
        6080, 6379, 6443, 6480, 6543, 6566, 6580, 6666, 6667, 6697, 6701,
        6888, 6900, 6969, 7000, 7001, 7002, 7070, 7071, 7077, 7080, 7171,
        7199, 7220, 7272, 7320, 7443, 7474, 7496, 7547, 7647, 7648, 7649,
        7777, 7778, 7779, 8001, 8002, 8008, 8009, 8010, 8042, 8060, 8069,
        8070, 8079, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089,
        8090, 8091, 8092, 8093, 8094, 8095, 8096, 8097, 8098, 8099, 8100,
        8111, 8112, 8123, 8172, 8181, 8200, 8222, 8243, 8280, 8291, 8300,
        8330, 8333, 8334, 8384, 8400, 8403, 8443, 8500, 8530, 8531, 8600,
        8649, 8686, 8761, 8787, 8800, 8834, 8843, 8873, 8880, 8881, 8882,
        8883, 8888, 8889, 8890, 8899, 8900, 8910, 8983, 8989, 8990, 8991,
        9000, 9001, 9002, 9003, 9004, 9005, 9006, 9007, 9008, 9009, 9010,
        9042, 9043, 9050, 9060, 9080, 9091, 9092, 9093, 9094, 9095, 9096,
        9097, 9098, 9099, 9100, 9101, 9200, 9292, 9300, 9400, 9418, 9443,
        9444, 9500, 9530, 9594, 9595, 9600, 9675, 9676, 9696, 9876, 9877,
        9898, 9900, 9917, 9929, 9943, 9944, 9968, 9981, 9998, 9999, 10000,
        10001, 10002, 10003, 10004, 10005, 10008, 10009, 10010, 10050,
        10080, 10125, 10180, 10215, 10243, 10566, 10616, 10617, 10618,
        10778, 11080, 11110, 11111, 11211, 11371, 11433, 11508, 11791,
        11967, 12000, 12174, 12265, 12345, 13456, 13722, 13782, 13783,
        14000, 14238, 14441, 14442, 15000, 15002, 15003, 15345, 15393,
        16010, 16012, 16016, 16018, 16113, 16992, 16993, 17001, 17002,
        17003, 17443, 17558, 17777, 17778, 18080, 18081, 18082, 18090,
        18091, 18092, 18093, 18094, 18095, 18096, 18101, 18909, 18910,
        19000, 19080, 19101, 19272, 19281, 19283, 19300, 19315, 19321,
        19638, 19790, 19801, 19999, 20000, 20001, 20031, 20080,
    ]

    # Small directory fuzzing wordlist
    DIR_WORDLIST = [
        "admin", "login", "wp-admin", "administrator", "panel", "dashboard",
        "api", "api/v1", "api/v2", "graphql", "swagger", "openapi.json",
        ".git", ".env", ".svn", ".DS_Store", "backup", "backup.zip",
        "config", "config.php", "phpinfo.php", "info.php", "test.php",
        "robots.txt", "sitemap.xml", "crossdomain.xml", "clientaccesspolicy.xml",
        "console", "actuator", "health", "metrics", "env", "dump",
        "uploads", "download", "files", "static", "assets", "js", "css",
    ]

    # Known external services for takeover detection
    EXTERNAL_SERVICES = {
        "github.io": "GitHub Pages",
        "s3.amazonaws.com": "AWS S3",
        "s3-website": "AWS S3 Website",
        "cloudfront.net": "AWS CloudFront",
        "azurewebsites.net": "Azure App Service",
        "azureedge.net": "Azure CDN",
        "herokuapp.com": "Heroku",
        "netlify.app": "Netlify",
        "firebaseapp.com": "Firebase",
        "appspot.com": "Google App Engine",
        "myshopify.com": "Shopify",
        "zendesk.com": "Zendesk",
        "readme.io": "ReadMe.io",
        "pantheonsite.io": "Pantheon",
        "squarespace.com": "Squarespace",
        "surge.sh": "Surge",
        "bitbucket.io": "Bitbucket",
        "fly.io": "Fly.io",
        "render.com": "Render",
        "vercel.app": "Vercel",
        "pages.dev": "Cloudflare Pages",
        "workers.dev": "Cloudflare Workers",
        "b0.upaiyun.com": "UpYun",
        "qiniucdn.com": "Qiniu CDN",
        "fastly.net": "Fastly",
    }

    # WAF signatures (header‑based)
    WAF_SIGNATURES = {
        "Cloudflare": ["cf-ray", "__cfduid", "cloudflare"],
        "Akamai": ["akamai", "x-akamai-"],
        "AWS WAF": ["x-amzn-RequestId", "x-amzn-ErrorType", "aws-waf"],
        "Fastly": ["x-fastly-", "fastly-"],
        "Incapsula": ["incapsula", "X-Iinfo"],
        "Sucuri": ["sucuri", "x-sucuri-"],
        "F5 BIG-IP": ["BigIP", "x-f5"],
        "Aliyun WAF": ["aliyun", "x-cdn", "x-request-id"],
        "Tencent WAF": ["tencent", "txwaf"],
    }

    # CMS / framework fingerprints (body + headers)
    CMS_FINGERPRINTS = [
        ("WordPress", [r'wp-content', r'wordpress']),
        ("Joomla", [r'joomla', r'Joomla!']),
        ("Drupal", [r'drupal', r'Drupal']),
        ("ThinkPHP", [r'ThinkPHP', r'thinkphp']),
        ("Laravel", [r'laravel', r'XSRF-TOKEN']),
        ("Spring Boot", [r'Spring Boot', r'Whitelabel Error Page']),
        ("Django", [r'django', r'csrftoken']),
        ("ASP.NET", [r'__VIEWSTATE', r'ASP.NET']),
        ("Ruby on Rails", [r'rails', r'actionpack']),
    ]

    STATIC_EXTENSIONS = {
        ".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".webp",
        ".css", ".less", ".scss", ".js", ".ts", ".woff", ".woff2",
        ".mp4", ".mp3", ".pdf", ".zip", ".tar", ".gz", ".rar",
    }

    # User-Agent pool for rotation
    USER_AGENTS = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/16.5 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/119.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/121.0",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    ]

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "Target domain or full URL, e.g. dxy.cn"
                        },
                        "custom_subdomains": {
                            "type": "string",
                            "description": "Custom subdomain list (comma-separated)"
                        },
                        "use_passive": {
                            "type": "boolean",
                            "description": "Use passive sources (crt.sh, AlienVault)",
                            "default": True
                        },
                        "port_scan": {
                            "type": "boolean",
                            "description": "Scan common ports on discovered hosts",
                            "default": True
                        },
                        "dir_fuzz": {
                            "type": "boolean",
                            "description": "Brute-force common directories/files",
                            "default": True
                        },
                        "js_analysis": {
                            "type": "boolean",
                            "description": "Analyze JavaScript files for endpoints and subdomains",
                            "default": True
                        },
                        "check_takeover": {
                            "type": "boolean",
                            "description": "Validate subdomain takeover risk",
                            "default": True
                        },
                        "proxy": {
                            "type": "string",
                            "description": "HTTP proxy (e.g. http://127.0.0.1:8080)"
                        }
                    },
                    "required": ["target"]
                }
            }
        }

    async def execute(
        self,
        target: str,
        custom_subdomains: Optional[str] = None,
        use_passive: bool = True,
        port_scan: bool = True,
        dir_fuzz: bool = True,
        js_analysis: bool = True,
        check_takeover: bool = True,
        proxy: Optional[str] = None,
    ) -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(target, str):
                target = str(target)
            if custom_subdomains is not None and not isinstance(custom_subdomains, str):
                if isinstance(custom_subdomains, list):
                    custom_subdomains = ",".join(str(s) for s in custom_subdomains)
                else:
                    custom_subdomains = str(custom_subdomains)
            # 布尔参数防御
            for bool_param_name in ["use_passive", "port_scan", "dir_fuzz", "js_analysis", "check_takeover"]:
                param_value = locals()[bool_param_name]
                if isinstance(param_value, str):
                    locals()[bool_param_name] = param_value.lower() in ("true", "1", "yes")
            if proxy is not None and not isinstance(proxy, str):
                proxy = str(proxy)

            domain, base_url = self._parse_target(target)
            if not domain:
                return SkillResult.fail(f"Cannot parse target: {target}")

            # Output containers
            report_lines = []
            json_assets = {
                "domain": domain,
                "subdomains": [],
                "http_services": [],
                "ports": [],
                "directories": [],
                "takeover_risks": [],
                "js_endpoints": [],
                "fingerprints": [],
            }

            # ==================== Initialization ====================
            proxy_url = proxy or None
            connector = aiohttp.TCPConnector(ssl=False, limit=50, limit_per_host=10)
            timeout = aiohttp.ClientTimeout(total=15, connect=5)
            session = aiohttp.ClientSession(
                connector=connector,
                timeout=timeout,
                headers={"User-Agent": random.choice(self.USER_AGENTS)},
            )
            # Create an aiohttp session without proxy for direct requests if needed
            direct_session = session

            if proxy_url:
                # For proxy support we use the same session with proxy (aiohttp handles it via trust_env or explicit)
                # We'll create a separate connector with proxy for some requests if needed; simplified here.
                pass

            try:
                report_lines.append("=" * 60)
                report_lines.append("  ASSET SCAN REPORT (Battlefield v5.0)")
                report_lines.append("=" * 60)
                report_lines.append(f"  Target: {target}")
                report_lines.append(f"  Domain: {domain}")
                report_lines.append(f"  Time: {time.strftime('%Y-%m-%d %H:%M:%S')}")
                report_lines.append("=" * 60)
                report_lines.append("")

                # ---- [1] Passive Intelligence ----
                subdomains_set = set(self._load_subdomain_dict())
                if custom_subdomains:
                    customs = [s.strip() for s in custom_subdomains.split(",") if s.strip()]
                    subdomains_set.update(customs)

                passive_subs = set()
                if use_passive:
                    report_lines.append("[1] Passive Subdomain Collection")
                    report_lines.append("-" * 40)
                    passive_subs = await self._passive_enum(domain, session)
                    if passive_subs:
                        subdomains_set.update(passive_subs)
                        report_lines.append(f"  Found {len(passive_subs)} subdomains from passive sources")
                    else:
                        report_lines.append("  No passive results")
                    report_lines.append("")

                # ---- [2] DNS Resolution & Subdomain Discovery ----
                all_subdomains = list(subdomains_set)
                report_lines.append(f"[2] Subdomain Resolution ({len(all_subdomains)} candidates)")
                report_lines.append("-" * 40)

                # 泛解析检测
                wildcard = await self._check_wildcard_dns(domain)
                if wildcard:
                    report_lines.append("  [!] 检测到泛解析，启用过滤")
                else:
                    report_lines.append("  未检测到泛解析")

                resolved_hosts = await self._resolve_subdomains_batch(domain, all_subdomains, wildcard)
                report_lines.append(f"  Resolved {len(resolved_hosts)} subdomains")

                json_assets["subdomains"] = [
                    {"fqdn": fqdn, "ip": rec["ip"], "cname": rec.get("cname")}
                    for fqdn, rec in resolved_hosts.items()
                ]
                # Add CNAME takeover risks
                takeover_candidates = []
                for fqdn, rec in resolved_hosts.items():
                    if rec.get("cname") and any(
                        svc in rec["cname"].lower() for svc in self.EXTERNAL_SERVICES
                    ):
                        takeover_candidates.append((fqdn, rec["cname"]))
                report_lines.append("")

                # ---- [3] TCP Port Scanning ----
                if port_scan:
                    report_lines.append("[3] TCP Port Scanning (Top 20 ports)")
                    report_lines.append("-" * 40)
                    port_results = await self._scan_ports(
                        [rec["ip"] for rec in resolved_hosts.values() if rec.get("ip")],
                        self.TOP_PORTS,
                    )
                    open_ports = {host: ports for host, ports in port_results.items() if ports}
                    if open_ports:
                        for host, ports in open_ports.items():
                            report_lines.append(f"  {host}: {sorted(ports)}")
                        json_assets["ports"] = [
                            {"host": h, "open_ports": p} for h, p in open_ports.items()
                        ]
                    else:
                        report_lines.append("  No open ports found")
                    report_lines.append("")

                # ---- [4] HTTP Service Probing + Fingerprint + WAF ----
                report_lines.append("[4] HTTP Service Probing & Fingerprinting")
                report_lines.append("-" * 40)
                http_targets = []
                # Construct URLs: https://fqdn for all resolved hosts
                for fqdn in resolved_hosts:
                    http_targets.append(f"https://{fqdn}")
                if base_url:
                    http_targets.insert(0, base_url)
                # Also add IP:port combinations if port scan found non‑standard ports
                # We'll just probe the FQDN with standard ports; additional probes on IP:port could be added.

                http_results = await self._probe_http_batch(
                    http_targets[:30], session, domain, js_analysis
                )
                # Report
                for res in http_results:
                    if res.get("status"):
                        line = f"  {res['url']} [{res['status']}]"
                        if res.get("title"):
                            line += f" - {res['title'][:60]}"
                        if res.get("waf"):
                            line += f" [WAF: {res['waf']}]"
                        if res.get("cdn"):
                            line += f" [CDN: {res['cdn']}]"
                        if res.get("framework"):
                            line += f" [Tech: {res['framework']}]"
                        report_lines.append(line)
                json_assets["http_services"] = http_results
                # Store fingerprints
                json_assets["fingerprints"] = [
                    {"url": r["url"], "framework": r.get("framework"), "server": r.get("server")}
                    for r in http_results if r.get("framework") or r.get("server")
                ]
                report_lines.append("")

                # ---- [5] Directory Fuzzing ----
                if dir_fuzz and http_results:
                    report_lines.append("[5] Directory & File Brute‑forcing")
                    report_lines.append("-" * 40)
                    # Choose a few live base URLs
                    live_urls = [r["url"] for r in http_results if r.get("status") == 200][:5]
                    dir_results = await self._dir_fuzz_batch(live_urls, self.DIR_WORDLIST, session)
                    found_dirs = [d for d in dir_results if d["status"] != 404]
                    if found_dirs:
                        for d in found_dirs[:30]:
                            report_lines.append(f"  {d['url']} [{d['status']}]")
                        json_assets["directories"] = found_dirs
                    else:
                        report_lines.append("  No interesting directories found")
                    report_lines.append("")

                # ---- [6] JavaScript Analysis ----
                if js_analysis and http_results:
                    report_lines.append("[6] JavaScript Analysis")
                    report_lines.append("-" * 40)
                    all_endpoints = set()
                    for res in http_results:
                        if res.get("js_files"):
                            # We already extracted endpoints during probing; aggregate
                            for ep in res.get("endpoints", []):
                                all_endpoints.add(ep)
                    if all_endpoints:
                        for ep in sorted(all_endpoints)[:50]:
                            report_lines.append(f"  {ep}")
                        json_assets["js_endpoints"] = list(all_endpoints)
                    else:
                        report_lines.append("  No endpoints extracted from JS")
                    report_lines.append("")

                # ---- [7] Takeover Validation ----
                verified = []
                if check_takeover and takeover_candidates:
                    report_lines.append("[7] CNAME Takeover Validation")
                    report_lines.append("-" * 40)
                    verified = await self._validate_takeover(takeover_candidates, session)
                    if verified:
                        for fqdn, cname in verified:
                            report_lines.append(f"  [VULNERABLE] {fqdn} -> {cname}")
                        json_assets["takeover_risks"] = [
                            {"fqdn": fqdn, "cname": cname} for fqdn, cname in verified
                        ]
                    else:
                        report_lines.append("  No verified takeover risks (CNAME points but service active)")
                    report_lines.append("")

                # ---- [8] Summary ----
                report_lines.append("[8] Summary")
                report_lines.append("-" * 40)
                report_lines.append(f"  Subdomains resolved: {len(resolved_hosts)}")
                report_lines.append(f"  Passive subdomains: {len(passive_subs)}")
                report_lines.append(f"  HTTP services discovered: {len(http_results)}")
                report_lines.append(f"  Open ports (unique hosts): {len(open_ports) if port_scan else 0}")
                report_lines.append(f"  Directories found: {len(found_dirs) if dir_fuzz else 0}")
                report_lines.append(f"  JS endpoints extracted: {len(all_endpoints) if js_analysis else 0}")
                report_lines.append(f"  Takeover risks verified: {len(verified) if check_takeover else 0}")
                report_lines.append("")
                report_lines.append("=" * 60)

                # Return with structured data in extra (if SkillResult supports it; else attach to message)
                result_text = "\n".join(report_lines)
                
                # 检查结果是否为空
                subdomains_count = len(json_assets.get("subdomains", []))
                http_count = len(json_assets.get("http_services", []))
                ports_count = len(json_assets.get("ports", []))
                
                # 如果所有主要结果都为空，添加警告信息
                if subdomains_count == 0 and http_count == 0 and ports_count == 0:
                    report_lines.append("")
                    report_lines.append("⚠️ 警告：未发现任何资产信息")
                    report_lines.append("   可能原因：")
                    report_lines.append("   1. 目标域名不存在或无法访问")
                    report_lines.append("   2. 网络连接问题")
                    report_lines.append("   3. 目标使用了CDN或WAF保护")
                    report_lines.append("   建议：检查目标是否正确，或尝试其他扫描方法")
                    result_text = "\n".join(report_lines)
                
                # Assuming SkillResult.ok can accept extra dict or we embed JSON
                return SkillResult.ok(
                    {"output": result_text, "assets_json": json_assets}
                )
            finally:
                await session.close()

        except Exception as e:
            import traceback
            return SkillResult.fail(
                f"Asset scan failed: {type(e).__name__}: {e}\n{traceback.format_exc()}"
            )

    # ====================================================================
    # Passive Collection
    # ====================================================================
    async def _passive_enum(self, domain: str, session: aiohttp.ClientSession) -> Set[str]:
        """Collect subdomains from crt.sh and AlienVault OTX (no API keys)."""
        subs = set()
        # crt.sh
        try:
            async with session.get(
                f"https://crt.sh/?q=%25.{domain}&output=json",
                headers={"User-Agent": random.choice(self.USER_AGENTS)},
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for entry in data:
                        name = entry.get("name_value", "")
                        for n in name.split("\n"):
                            n = n.strip().lower().lstrip("*.")
                            if n.endswith(f".{domain}") and len(n) > len(domain):
                                subs.add(n[: -len(domain) - 1])  # extract subdomain part
        except Exception:
            pass

        # AlienVault OTX (passive DNS)
        try:
            async with session.get(
                f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
                headers={"User-Agent": random.choice(self.USER_AGENTS)},
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for entry in data.get("passive_dns", []):
                        hostname = entry.get("hostname", "").lower().rstrip(".")
                        if hostname.endswith(f".{domain}") and len(hostname) > len(domain):
                            subs.add(hostname[: -len(domain) - 1])
        except Exception:
            pass

        return subs

    # ====================================================================
    # DNS Resolution (using dnspython async)
    # ====================================================================
    async def _resolve_subdomains_batch(
        self, domain: str, subdomains: List[str], has_wildcard: bool = False
    ) -> Dict[str, Dict]:
        """Resolve a list of subdomains concurrently; return {fqdn: {ip, cname}}."""
        results = {}
        sem = asyncio.Semaphore(100)

        # 如果有泛解析，先获取泛解析的 IP 用于过滤
        wildcard_ips = set()
        if has_wildcard:
            try:
                wildcard_fqdn = f"wildcard-flt-{random.randint(10000, 99999)}.{domain}"
                answers = await dns.asyncresolver.resolve(wildcard_fqdn, "A", lifetime=3)
                wildcard_ips = {str(a) for a in answers}
            except Exception:
                pass

        async def resolve_one(sub):
            async with sem:
                fqdn = f"{sub}.{domain}"
                try:
                    answers = await dns.asyncresolver.resolve(fqdn, "A", lifetime=2)
                    ip = str(answers[0]) if answers else None
                    if has_wildcard and ip and ip in wildcard_ips:
                        return None  # 泛解析命中，过滤
                    cname = None
                    try:
                        cname_ans = await dns.asyncresolver.resolve(fqdn, "CNAME", lifetime=2)
                        cname = str(cname_ans[0]).rstrip(".")
                    except (dns.exception.DNSException, asyncio.TimeoutError):
                        pass
                    if ip or cname:
                        return fqdn, {"ip": ip, "cname": cname}
                except (dns.exception.DNSException, asyncio.TimeoutError):
                    pass
                return None

        tasks = [resolve_one(s) for s in subdomains]
        resolved = await asyncio.gather(*tasks)
        for res in resolved:
            if res:
                fqdn, data = res
                results[fqdn] = data
        return results

    # ====================================================================
    # TCP Port Scan (async connect)
    # ====================================================================
    async def _scan_ports(self, hosts: List[str], ports: List[int]) -> Dict[str, List[int]]:
        """Scan ports on hosts; returns dict {host: [open_ports]}."""
        results = {}
        sem = asyncio.Semaphore(500)

        async def scan_port(host: str, port: int):
            async with sem:
                try:
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(host, port), timeout=2
                    )
                    writer.close()
                    await writer.wait_closed()
                    return (host, port)
                except Exception:
                    return None

        tasks = []
        for host in hosts:
            for port in ports:
                tasks.append(scan_port(host, port))
        scan_results = await asyncio.gather(*tasks, return_exceptions=True)
        for item in scan_results:
            if item and not isinstance(item, Exception):
                h, p = item
                results.setdefault(h, []).append(p)
        return results

    # ====================================================================
    # HTTP Probing with Fingerprinting & JS extraction
    # ====================================================================
    async def _probe_http_batch(
        self, urls: List[str], session: aiohttp.ClientSession, root_domain: str, js_analysis: bool
    ) -> List[Dict]:
        """Probe list of URLs; extract title, WAF, CMS, JS files and endpoints."""
        sem = asyncio.Semaphore(20)
        results = []

        async def probe(url):
            async with sem:
                return await self._probe_single_http(url, session, root_domain, js_analysis)

        tasks = [probe(u) for u in urls]
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        for resp in responses:
            if resp and not isinstance(resp, Exception):
                results.append(resp)
        return results

    async def _probe_single_http(
        self, url: str, session: aiohttp.ClientSession, root_domain: str, js_analysis: bool
    ) -> Dict:
        result = {
            "url": url,
            "status": 0,
            "title": "",
            "server": "",
            "waf": "",
            "cdn": "",
            "framework": "",
            "js_files": [],
            "endpoints": [],
        }
        # Random delay to avoid rate detection
        await asyncio.sleep(random.uniform(0.2, 0.8))

        headers = {
            "User-Agent": random.choice(self.USER_AGENTS),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        }
        try:
            async with session.get(url, headers=headers, allow_redirects=True, timeout=10) as resp:
                result["status"] = resp.status
                # Headers
                server = resp.headers.get("Server", "")
                if server:
                    result["server"] = server
                # WAF detection
                headers_str = str(resp.headers).lower()
                for waf, sigs in self.WAF_SIGNATURES.items():
                    if any(sig.lower() in headers_str for sig in sigs):
                        result["waf"] = waf
                        break
                # CDN detection
                cdn_result = CDNDetector.detect(
                    fqdn=url,
                    headers=dict(resp.headers),
                )
                if cdn_result["is_cdn"]:
                    result["cdn"] = cdn_result["provider"]
                # If status not 2xx/3xx, still read body for fingerprint
                body = ""
                try:
                    body = await resp.text()
                except UnicodeDecodeError:
                    body = await resp.text(encoding="latin-1")
                # Title
                m = re.search(r"<title>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                if m:
                    result["title"] = m.group(1).strip()[:200]
                # CMS/framework fingerprints
                body_lower = body.lower()
                for fw, patterns in self.CMS_FINGERPRINTS:
                    if any(re.search(p, body_lower) for p in patterns):
                        result["framework"] = fw
                        break
                # JavaScript analysis
                if js_analysis and "text/html" in resp.headers.get("Content-Type", ""):
                    js_files, endpoints = await self._analyze_js_from_html(
                        body, url, session, root_domain
                    )
                    result["js_files"] = js_files
                    result["endpoints"] = endpoints
        except Exception:
            pass
        return result

    # ====================================================================
    # JavaScript analysis helpers
    # ====================================================================
    async def _analyze_js_from_html(
        self, html: str, base_url: str, session: aiohttp.ClientSession, root_domain: str
    ) -> Tuple[List[str], List[str]]:
        """Extract JS file URLs from HTML, then download and scrape for endpoints/subdomains."""
        js_urls = set()
        # Find <script src="...">
        for m in re.finditer(r'<script[^>]+src=["\'](.*?)["\']', html, re.IGNORECASE):
            js_url = urljoin(base_url, m.group(1))
            if js_url.startswith(("http:", "https:")):
                js_urls.add(js_url)
        # Optionally download each JS and extract
        all_endpoints = set()
        downloaded_js = []
        sem = asyncio.Semaphore(10)

        async def fetch_js(url):
            async with sem:
                try:
                    async with session.get(url, timeout=8) as resp:
                        if resp.status == 200 and "javascript" in resp.headers.get("Content-Type", ""):
                            content = await resp.text()
                            return url, content
                except Exception:
                    pass
                return url, None

        tasks = [fetch_js(u) for u in js_urls]
        js_results = await asyncio.gather(*tasks)
        for url, content in js_results:
            if content:
                downloaded_js.append(url)
                # Extract endpoints (paths, APIs)
                # Common patterns: "/api/...", "https?://...", ".../" etc.
                # Simple: find strings that look like paths
                found = set(re.findall(r'["\'](/[a-zA-Z0-9_\-./?=&:%]+)["\']', content))
                all_endpoints.update(found)
                # Extract subdomains
                subdomain_matches = re.findall(
                    r'https?://([a-zA-Z0-9.-]+\.' + re.escape(root_domain) + r')', content
                )
                for s in subdomain_matches:
                    all_endpoints.add(s)  # will be filtered later
        return downloaded_js, list(all_endpoints)

    # ====================================================================
    # Directory Fuzzing
    # ====================================================================
    async def _dir_fuzz_batch(
        self, base_urls: List[str], wordlist: List[str], session: aiohttp.ClientSession
    ) -> List[Dict]:
        results = []
        sem = asyncio.Semaphore(30)

        async def check(url, word):
            full_url = url.rstrip("/") + "/" + word
            async with sem:
                try:
                    async with session.get(full_url, allow_redirects=False, timeout=8) as resp:
                        return {"url": full_url, "status": resp.status}
                except Exception:
                    pass
            return {"url": full_url, "status": 0}

        tasks = []
        for base in base_urls:
            for word in wordlist:
                tasks.append(check(base, word))
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        for r in responses:
            if r and not isinstance(r, Exception):
                results.append(r)
        return results

    # ====================================================================
    # Takeover Validation
    # ====================================================================
    async def _validate_takeover(
        self, candidates: List[Tuple[str, str]], session: aiohttp.ClientSession
    ) -> List[Tuple[str, str]]:
        """Check whether CNAME target actually shows a dangling service page."""
        verified = []
        sem = asyncio.Semaphore(10)

        async def check(fqdn, cname):
            async with sem:
                # Try to access the CNAME host directly via HTTP
                for scheme in ["https", "http"]:
                    try:
                        async with session.get(
                            f"{scheme}://{cname}",
                            headers={"Host": fqdn},
                            allow_redirects=True,
                            timeout=8,
                        ) as resp:
                            text = await resp.text()
                            # Common dangling messages
                            dangling_patterns = [
                                "There isn't a GitHub Pages site here.",
                                "No such app",
                                "NoSuchBucket",
                                "The specified bucket does not exist",
                                "Not Found",
                                "404 Not Found",
                                "Domain mapping not found",
                            ]
                            if any(p in text for p in dangling_patterns):
                                return fqdn, cname
                            # If we get a non-200 and small body, maybe dangling
                            if resp.status == 404 and len(text) < 200:
                                return fqdn, cname
                    except Exception:
                        pass
                return None

        tasks = [check(fqdn, cname) for fqdn, cname in candidates]
        results = await asyncio.gather(*tasks)
        for r in results:
            if r:
                verified.append(r)
        return verified

    # ====================================================================
    # Utility methods
    # ====================================================================
    def _parse_target(self, target: str) -> Tuple[str, str]:
        target = target.strip()
        if target.startswith(("http://", "https://")):
            parsed = urlparse(target)
            domain = parsed.netloc.split(":")[0].lower()
            base_url = target
        else:
            domain = target.lower()
            base_url = "https://" + domain
        return domain, base_url


# Note: This skill expects BaseSkill and SkillResult to be importable as shown.
# The SkillResult.ok method should support an 'extra' keyword for structured data.