"""
OSINT 信息收集技能 - osint_collector
Wayback Machine 历史存档 / GitHub 代码搜索 / 搜索引擎语法搜索 / CommonCrawl
"""
import asyncio
import json
from typing import Dict, List, Optional
from urllib.parse import urlparse

import aiohttp

from framework.skill_base import BaseSkill, SkillResult
from skills.lib.osint_search import (
    WaybackMachine,
    GitHubSearch,
    GoogleDorking,
    CommonCrawlSearch,
    URLScanSearch,
    PassiveDNSCollector,
)


class OsintCollectorSkill(BaseSkill):
    name = "osint_collector"
    description = "OSINT信息收集：WaybackMachine历史存档/GitHub代码泄露/搜索引擎Dork/CommonCrawl/URLScan.io"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": (
                    "OSINT信息收集：从多个公开数据源收集目标信息。"
                    "Wayback Machine历史URL/路径/敏感文件、GitHub代码搜索、"
                    "搜索引擎Dork链接生成、CommonCrawl索引、URLScan.io、被动子域名收集"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target": {
                            "type": "string",
                            "description": "目标域名（如 example.com）"
                        },
                        "module": {
                            "type": "string",
                            "enum": ["all", "wayback", "github", "dork", "passive", "urlscan"],
                            "default": "all",
                            "description": "OSINT模块"
                        },
                        "github_token": {
                            "type": "string",
                            "description": "GitHub Token（可选，提供后可搜索代码泄露）",
                            "default": ""
                        }
                    },
                    "required": ["target"]
                }
            }
        }

    async def execute(self, target: str, module: str = "all",
                      github_token: str = "") -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(target, str):
                target = str(target)
            if not isinstance(module, str):
                module = str(module) if module else "all"
            if not isinstance(github_token, str):
                github_token = str(github_token) if github_token else ""

            domain = target.strip().lower()
            if domain.startswith(("http://", "https://")):
                domain = urlparse(domain).netloc

            lines = []
            lines.append("=" * 60)
            lines.append("  OSINT 信息收集报告")
            lines.append("=" * 60)
            lines.append(f"  Target: {domain}")
            lines.append(f"  Module: {module}")
            lines.append("")

            connector = aiohttp.TCPConnector(ssl=False, limit=10)
            async with aiohttp.ClientSession(connector=connector, timeout=aiohttp.ClientTimeout(total=30)) as session:
                all_paths = set()
                all_subs = set()
                all_sensitive = []

                # 1. Wayback Machine
                if module in ("all", "wayback"):
                    lines.append("[1] Wayback Machine 历史存档")
                    lines.append("-" * 40)
                    wb_paths = await WaybackMachine.query_paths(domain, session)
                    if wb_paths:
                        all_paths.update(wb_paths)
                        lines.append(f"  发现 {len(wb_paths)} 个历史路径:")
                        for p in sorted(wb_paths)[:30]:
                            lines.append(f"    {p}")
                    else:
                        lines.append("  未查询到历史记录")
                    wb_sensitive = await WaybackMachine.query_sensitive(domain, session)
                    if wb_sensitive:
                        all_sensitive.extend(wb_sensitive)
                        lines.append(f"  [!] 发现 {len(wb_sensitive)} 个敏感历史文件:")
                        for s in wb_sensitive[:10]:
                            lines.append(f"    {s['url']} ({s['timestamp']})")
                    lines.append("")

                # 2. GitHub 搜索
                if module in ("all", "github"):
                    lines.append("[2] GitHub 代码搜索")
                    lines.append("-" * 40)
                    gh_results = await GitHubSearch.search(domain, session, github_token)
                    if gh_results:
                        for r in gh_results[:20]:
                            url_str = r.get("url", r.get("repo", ""))
                            lines.append(f"  {r['source']}: {url_str}")
                    else:
                        lines.append("  未发现匹配结果（尝试提供 GitHub Token 获取更多结果）")
                    lines.append("")

                # 3. 搜索引擎 Dork
                if module in ("all", "dork"):
                    lines.append("[3] 搜索引擎 Dork 建议")
                    lines.append("-" * 40)
                    dorks = await GoogleDorking.search(domain, session)
                    for d in dorks[:10]:
                        lines.append(f"  {d['dork']}")
                    lines.append("  (需在浏览器中手动打开搜索链接)")
                    lines.append("")

                # 4. CommonCrawl
                if module in ("all", "passive"):
                    lines.append("[4] CommonCrawl 索引")
                    lines.append("-" * 40)
                    cc_urls = await CommonCrawlSearch.query(domain, session)
                    if cc_urls:
                        lines.append(f"  发现 {len(cc_urls)} 个 URL:")
                        for u in cc_urls[:15]:
                            lines.append(f"    {u}")
                    else:
                        lines.append("  未查询到记录")
                    lines.append("")

                # 5. URLScan.io
                if module in ("all", "urlscan"):
                    lines.append("[5] URLScan.io")
                    lines.append("-" * 40)
                    us_results = await URLScanSearch.query(domain, session)
                    if us_results:
                        for r in us_results[:10]:
                            lines.append(f"  {r.get('url','')} [{r.get('ip','')}] ({r.get('asn','')})")
                    else:
                        lines.append("  未查询到记录")
                    lines.append("")

                # 6. 被动子域名（仅 passive 模式）
                if module == "passive":
                    lines.append("[6] 被动子域名收集")
                    lines.append("-" * 40)
                    subs = await PassiveDNSCollector.collect_subdomains(domain, session)
                    if subs:
                        all_subs.update(subs)
                        lines.append(f"  发现 {len(subs)} 个子域名:")
                        for s in sorted(subs)[:30]:
                            lines.append(f"    {s}")
                    else:
                        lines.append("  未发现子域名")
                    lines.append("")

            lines.append("=" * 60)
            summary = {
                "domain": domain,
                "paths_found": len(all_paths),
                "subdomains_found": len(all_subs),
                "sensitive_files": len(all_sensitive),
                "paths": sorted(all_paths),
                "subdomains": sorted(all_subs),
                "sensitive": all_sensitive,
            }
            
            # 检查是否所有主要结果都为空
            if len(all_paths) == 0 and len(all_subs) == 0 and len(all_sensitive) == 0:
                lines.append("")
                lines.append("⚠️ 警告：未发现任何OSINT信息")
                lines.append("   可能原因：")
                lines.append("   1. 目标域名不存在或无法访问")
                lines.append("   2. 网络连接问题")
                lines.append("   3. 目标使用了隐私保护服务")
                lines.append("   建议：检查目标是否正确，或尝试其他扫描方法")
            
            return SkillResult.ok({"output": "\n".join(lines), "details": summary})

        except Exception as e:
            return SkillResult.fail(f"OSINT收集失败: {type(e).__name__}: {e}")
