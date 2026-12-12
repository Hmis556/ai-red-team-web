"""
OSINT 搜索引擎模块
Wayback Machine / GitHub 代码搜索 / 搜索引擎语法搜索
无需 API Key 的公开数据源优先
"""
import asyncio
import json
import re
from typing import Dict, List, Optional, Set
from urllib.parse import quote, urljoin, urlparse

import aiohttp


class WaybackMachine:
    """Wayback Machine 历史存档查询"""

    @staticmethod
    async def query(domain: str, session: aiohttp.ClientSession,
                    limit: int = 200) -> List[Dict]:
        """
        查询 Wayback Machine CDX API 获取历史 URL
        返回 [{url, timestamp, status, mime}]
        """
        results = []
        try:
            cdx_url = (
                f"https://web.archive.org/cdx/search/cdx"
                f"?url={domain}/*"
                f"&output=json"
                f"&fl=original,timestamp,statuscode,mimetype"
                f"&limit={limit}"
                f"&filter=statuscode:200"
            )
            async with session.get(cdx_url, timeout=30) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for row in data[1:]:  # skip header
                        if len(row) >= 4:
                            results.append({
                                "url": row[0],
                                "timestamp": row[1],
                                "status": row[2],
                                "mime": row[3],
                            })
        except Exception:
            pass
        return results

    @staticmethod
    async def query_paths(domain: str, session: aiohttp.ClientSession,
                          limit: int = 500) -> Set[str]:
        """提取历史路径（去重URL路径部分）"""
        urls = await WaybackMachine.query(domain, session, limit)
        paths = set()
        for entry in urls:
            try:
                parsed = urlparse(entry["url"])
                path = parsed.path if parsed.path else "/"
                if path not in ("/", "") and not path.endswith((".js", ".css", ".png", ".jpg", ".gif", ".svg")):
                    paths.add(path)
            except Exception:
                pass
        return paths

    @staticmethod
    async def query_sensitive(domain: str, session: aiohttp.ClientSession) -> List[Dict]:
        """查询敏感历史记录（备份文件、配置文件等）"""
        sensitive_exts = [".zip", ".tar", ".gz", ".sql", ".bak", ".old",
                          ".env", ".config", ".yml", ".yaml", ".xml", ".json"]
        all_urls = await WaybackMachine.query(domain, session, limit=500)
        return [u for u in all_urls if any(u["url"].lower().endswith(ext) for ext in sensitive_exts)]


class GitHubSearch:
    """GitHub 代码搜索（无需 API Key 的公共搜索）"""

    @staticmethod
    async def search(domain: str, session: aiohttp.ClientSession,
                     token: str = "") -> List[Dict]:
        """
        搜索 GitHub 上包含域名的代码片段
        如果提供 token 则使用 API（速率更高），否则使用网页搜索
        """
        results = []

        # 方式 1: GitHub API（需要 token）
        if token:
            headers = {"Authorization": f"token {token}", "Accept": "application/vnd.github.v3+json"}
            queries = [
                f'"{domain}"',
                f'"{domain}" filename:.env',
                f'"{domain}" filename:config',
                f'"{domain}" password',
                f'"{domain}" api_key',
            ]
            for query in queries:
                try:
                    url = f"https://api.github.com/search/code?q={quote(query)}&per_page=10"
                    async with session.get(url, headers=headers, timeout=15) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            for item in data.get("items", [])[:5]:
                                results.append({
                                    "source": "GitHub API",
                                    "query": query,
                                    "repo": item.get("repository", {}).get("full_name", ""),
                                    "path": item.get("path", ""),
                                    "url": item.get("html_url", ""),
                                })
                except Exception:
                    pass

        # 方式 2: 网页搜索（无需 token，简易版本）
        try:
            search_url = f"https://github.com/search?q=%22{quote(domain)}%22&type=code"
            async with session.get(search_url, timeout=15) as resp:
                body = await resp.text(errors="replace")
                # 简易提取代码片段链接
                for m in re.finditer(r'<a href="(/[^"]+?)"[^>]*class="[^"]*link[^"]*"[^>]*>', body):
                    path = m.group(1)
                    if "/blob/" in path:
                        results.append({
                            "source": "GitHub Web",
                            "url": f"https://github.com{path}",
                            "snippet": path,
                        })
        except Exception:
            pass

        return results


class GoogleDorking:
    """搜索引擎语法搜索（模拟，实际需要爬取搜索引擎结果）"""

    # 常见搜索引擎 dork 模板
    DORK_TEMPLATES = [
        "site:{domain} intitle:index.of",
        "site:{domain} ext:env",
        "site:{domain} ext:sql",
        "site:{domain} ext:bak",
        "site:{domain} ext:swp",
        "site:{domain} inurl:admin",
        "site:{domain} inurl:login",
        "site:{domain} inurl:api",
        "site:{domain} inurl:backup",
        "site:{domain} 'password'",
        "site:{domain} 'config'",
        "site:{domain} 'database'",
        "site:{domain} filetype:pdf",
        "site:{domain} filetype:xls",
        "site:{domain} filetype:zip",
        "site:{domain} filetype:sql",
    ]

    @staticmethod
    async def search(domain: str, session: aiohttp.ClientSession,
                     engine: str = "google") -> List[Dict]:
        """
        使用搜索引擎搜索（目前通过外部服务模拟）
        可以集成 SearXNG 等元搜索引擎
        """
        results = []
        # 目前返回构造好的搜索链接，由用户手动验证
        for dork in GoogleDorking.DORK_TEMPLATES:
            query = dork.format(domain=domain)
            search_url = f"https://www.google.com/search?q={quote(query)}"
            results.append({
                "dork": query,
                "search_url": search_url,
                "engine": engine,
            })
        return results


class CommonCrawlSearch:
    """CommonCrawl 索引查询（免费，无需 API Key）"""

    @staticmethod
    async def query(domain: str, session: aiohttp.ClientSession,
                    limit: int = 100) -> List[str]:
        """查询 CommonCrawl Index API"""
        results = []
        try:
            cc_url = (
                f"https://index.commoncrawl.org/CC-MAIN-2024-18-index"
                f"?url={domain}/*"
                f"&output=json"
                f"&limit={limit}"
            )
            async with session.get(cc_url, timeout=30) as resp:
                if resp.status == 200:
                    body = await resp.text(errors="replace")
                    for line in body.strip().split("\n"):
                        try:
                            entry = json.loads(line)
                            url = entry.get("url", "")
                            if url:
                                results.append(url)
                        except json.JSONDecodeError:
                            pass
        except Exception:
            pass
        return results


class URLScanSearch:
    """URLScan.io 搜索（免费 API）"""

    @staticmethod
    async def query(domain: str, session: aiohttp.ClientSession) -> List[Dict]:
        """查询 URLScan.io 公共 API"""
        results = []
        try:
            async with session.get(
                f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=20",
                timeout=15
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for item in data.get("results", []):
                        page = item.get("page", {})
                        results.append({
                            "url": page.get("url", ""),
                            "ip": page.get("ip", ""),
                            "domain": page.get("domain", ""),
                            "asn": page.get("asn", ""),
                            "server": page.get("server", ""),
                        })
        except Exception:
            pass
        return results


class PassiveDNSCollector:
    """被动 DNS 收集器 - 多源聚合"""

    SOURCES = ["crt.sh", "urlscan.io", "commoncrawl"]

    @staticmethod
    async def collect_subdomains(domain: str, session: aiohttp.ClientSession) -> Set[str]:
        """从多个公开源收集子域名"""
        subdomains = set()

        # crt.sh
        try:
            async with session.get(
                f"https://crt.sh/?q=%25.{domain}&output=json",
                timeout=15
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for entry in data:
                        name = entry.get("name_value", "")
                        for n in name.split("\n"):
                            n = n.strip().lower().lstrip("*.")
                            if n.endswith(f".{domain}") and n != domain:
                                subdomains.add(n)
        except Exception:
            pass

        # urlscan.io
        try:
            async with session.get(
                f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=100",
                timeout=15
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    for item in data.get("results", []):
                        page_domain = item.get("page", {}).get("domain", "")
                        if page_domain.endswith(f".{domain}"):
                            subdomains.add(page_domain)
        except Exception:
            pass

        return subdomains
