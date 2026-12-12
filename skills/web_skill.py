"""
上网技能 - 实现简单的网页访问功能
支持获取网页内容、搜索信息等
"""
import asyncio
import re
import ssl
import html as html_module
import urllib.parse
import urllib.request
import urllib.error
from typing import Optional

from framework.skill_base import BaseSkill, SkillResult


class WebFetchSkill(BaseSkill):
    """
    网页获取技能 - 访问指定 URL 并获取网页内容
    """
    name = "web_fetch"
    description = "访问一个网页 URL 并获取其文本内容，支持 HTTP 和 HTTPS"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "访问指定 URL 并获取网页的文本内容（HTML 会被解析提取纯文本）",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "要访问的网页 URL，如 https://www.example.com"
                        },
                        "max_length": {
                            "type": "integer",
                            "description": "返回内容的最大字符数，默认 3000，避免内容过长",
                            "default": 3000
                        },
                        "timeout": {
                            "type": "integer",
                            "description": "请求超时时间（秒），默认 10",
                            "default": 10
                        }
                    },
                    "required": ["url"]
                }
            }
        }

    async def execute(self, url: str, max_length: int = 3000,
                      timeout: int = 10) -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(url, str):
                url = str(url)
            if not isinstance(max_length, int):
                try:
                    max_length = int(max_length)
                except (ValueError, TypeError):
                    max_length = 3000
            if not isinstance(timeout, int):
                try:
                    timeout = int(timeout)
                except (ValueError, TypeError):
                    timeout = 10

            # URL 合法性检查
            if not url.startswith(("http://", "https://")):
                url = "https://" + url

            parsed = urllib.parse.urlparse(url)
            if not parsed.netloc:
                return SkillResult.fail(f"无效的 URL: {url}")

            # 创建 SSL 上下文
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": (
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/120.0.0.0 Safari/537.36"
                    ),
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
                }
            )

            loop = asyncio.get_event_loop()
            response = await loop.run_in_executor(
                None,
                lambda: urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx)
            )
            html_content = response.read()

            # 尝试解码
            charset = response.headers.get_content_charset()
            if charset:
                try:
                    text = html_content.decode(charset)
                except (UnicodeDecodeError, LookupError):
                    text = html_content.decode("utf-8", errors="replace")
            else:
                try:
                    import charset_normalizer
                    detected = charset_normalizer.from_bytes(html_content)
                    text = str(detected.best()) if detected else html_content.decode("utf-8", errors="replace")
                except ImportError:
                    text = html_content.decode("utf-8", errors="replace")

            # 提取纯文本
            pure_text = self._html_to_text(text)

            # 检查纯文本是否为空
            if not pure_text or len(pure_text.strip()) == 0:
                return SkillResult.fail(f"网页内容为空，可能原因：页面使用JavaScript动态加载、页面内容被隐藏、或页面返回空内容")

            # 截取最大长度
            if len(pure_text) > max_length:
                pure_text = pure_text[:max_length] + f"\n\n......（内容过长，仅显示前 {max_length} 个字符）"

            info = (
                f"[网页访问成功]\n"
                f"URL: {url}\n"
                f"状态码: {response.status}\n"
                f"内容类型: {response.headers.get_content_type()}\n"
                f"内容长度: {len(pure_text)} 字符\n"
                f"{'-'*40}\n"
                f"{pure_text}"
            )
            return SkillResult.ok(info)

        except urllib.error.HTTPError as e:
            return SkillResult.fail(f"HTTP 请求失败: {e.code} {e.reason}")
        except urllib.error.URLError as e:
            return SkillResult.fail(f"无法访问该网址: {e.reason}")
        except TimeoutError:
            return SkillResult.fail(f"请求超时（{timeout}秒）")
        except Exception as e:
            return SkillResult.fail(f"请求失败: {type(e).__name__}: {e}")

    def _html_to_text(self, html: str) -> str:
        """将 HTML 转换为纯文本"""
        # 移除 script 和 style
        text = re.sub(r'<script[^>]*>.*?</script>', '', html, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r'<style[^>]*>.*?</style>', '', text, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r'<!--.*?-->', '', text, flags=re.DOTALL)

        # 块级标签替换为换行
        for tag in ['br', 'p', 'div', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
                     'tr', 'li', 'blockquote', 'section', 'article', 'nav',
                     'header', 'footer', 'figure', 'figcaption']:
            text = re.sub(f'<{tag}[^>]*>', '\n', text, flags=re.IGNORECASE)
            text = re.sub(f'</{tag}>', '\n', text, flags=re.IGNORECASE)

        text = re.sub(r'<[^>]+>', '', text)
        text = html_module.unescape(text)
        text = re.sub(r'[ \t]+', ' ', text)
        text = re.sub(r'\n{3,}', '\n\n', text)
        text = text.strip()
        return text


class WebSearchSkill(BaseSkill):
    """
    网页搜索技能 - 使用 Bing 搜索引擎（无需 API Key）
    """
    name = "web_search"
    description = "在互联网上搜索信息，返回搜索结果的标题、链接和摘要"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "在互联网上搜索信息，返回搜索结果的标题、链接和摘要",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "搜索关键词"
                        },
                        "max_results": {
                            "type": "integer",
                            "description": "最大返回结果数，默认 8",
                            "default": 8
                        }
                    },
                    "required": ["query"]
                }
            }
        }

    async def execute(self, query: str, max_results: int = 8) -> SkillResult:
        try:
            results = await self._search_bing_async(query, max_results)
            if results:
                return self._format_results(query, "Bing", results)

            return SkillResult.ok(f"[搜索] \"{query}\" 未找到相关结果")
        except Exception as e:
            return SkillResult.fail(f"搜索失败: {type(e).__name__}: {e}")

    async def _search_bing_async(self, query: str, max_results: int) -> list:
        """异步 Bing 搜索（避免阻塞事件循环）"""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None, self._search_bing_sync, query, max_results
        )

    def _search_bing_sync(self, query: str, max_results: int) -> list:
        """同步 Bing 搜索（在 executor 中运行）"""
        search_url = f"https://www.bing.com/search?q={urllib.parse.quote(query)}&count={max_results + 5}"

        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

        req = urllib.request.Request(
            search_url,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/125.0.0.0 Safari/537.36"
                ),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            }
        )

        response = urllib.request.urlopen(req, timeout=15, context=ssl_ctx)
        html_content = response.read().decode("utf-8", errors="replace")

        return self._parse_bing_results(html_content, max_results)

    def _parse_bing_results(self, html: str, max_results: int) -> list:
        """
        解析 Bing 搜索结果 — 支持多种 HTML 结构（Bing 经常改版）
        策略：逐级降级，直到找到结果
        """
        # ---- 策略 1: 从 id="b_results" 的 ol 中提取 ----
        results = self._extract_from_container(html, max_results)
        if results:
            return results

        # ---- 策略 2: 直接搜索所有搜索结果卡片 ----
        results = self._extract_from_cards(html, max_results)
        if results:
            return results

        # ---- 策略 3: 兜底 — 提取所有 h2 > a 链接 ----
        results = self._extract_all_links(html, max_results)
        if results:
            return results

        return []

    def _extract_from_container(self, html: str, max_results: int) -> list:
        """从 b_results 容器中提取（传统 Bing 结构）"""
        ol_match = re.search(r'<ol[^>]*id="b_results"[^>]*>(.*?)</ol>', html, re.DOTALL)
        if not ol_match:
            return []

        ol_content = ol_match.group(1)

        # 尝试多种可能的 class 名（Bing 换过多次）
        class_patterns = [
            r'b_algo', r'b_algo2', r'b_ans', r'b_ad',
            r'b_caption', r'b_title', r'b_overflow',
        ]
        for cls in class_patterns:
            li_pattern = rf'<li[^>]*class="[^"]*{cls}[^"]*"[^>]*>(.*?)</li>'
            items = re.findall(li_pattern, ol_content, re.DOTALL)
            if items:
                return self._extract_items(items, max_results)

        # 如果上面都没匹配到，提取所有 <li> 中的 <h2> 链接
        li_items = re.findall(r'<li[^>]*>(.*?)</li>', ol_content, re.DOTALL)
        return self._extract_items(li_items, max_results)

    def _extract_from_cards(self, html: str, max_results: int) -> list:
        """直接从搜索结果卡片提取（新版 Bing 结构）"""
        items = []

        # 新版 Bing 使用 data-code 属性的卡片结构
        card_patterns = [
            r'<div[^>]*class="[^"]*(?:card|result|search-result|item)[^"]*"[^>]*>(.*?)</div>\s*(?=<div|\Z)',
            r'<article[^>]*>(.*?)</article>',
        ]
        for pattern in card_patterns:
            cards = re.findall(pattern, html, re.DOTALL)
            if cards:
                items = cards
                break

        if not items:
            # 如果卡片没找到，从 h2 入手
            sections = re.split(r'<h2[^>]*>', html)
            if len(sections) > 1:
                # 每个 h2 后面的内容作为一个条目
                for sec in sections[1:max_results + 1]:
                    items.append(sec[:2000])

        return self._extract_items(items, max_results)

    def _extract_all_links(self, html: str, max_results: int) -> list:
        """兜底：直接提取所有 h2 > a 链接（最低要求）"""
        results = []
        link_pattern = r'<a[^>]*href="(https?://[^"]+)"[^>]*>(.*?)</a>'
        for m in re.finditer(link_pattern, html, re.DOTALL):
            url = m.group(1)
            title = re.sub(r'<[^>]+>', '', m.group(2)).strip()
            title = html_module.unescape(title)
            # 过滤掉明显不是搜索结果的链接
            if title and url and not any(
                x in url for x in ['bing.com', 'microsoft.com', 'go.microsoft.com']
            ):
                results.append({
                    "title": title,
                    "url": url,
                    "snippet": ""
                })
                if len(results) >= max_results:
                    break
        return results

    def _extract_items(self, items: list, max_results: int) -> list:
        """从 HTML 条目列表中提取标题、链接、摘要"""
        results = []
        for item in items[:max_results]:
            # 提取链接和标题
            link_match = re.search(
                r'<a[^>]*href="(https?://[^"]+)"[^>]*>(.*?)</a>',
                item, re.DOTALL
            )
            if not link_match:
                continue

            url = link_match.group(1)
            title = re.sub(r'<[^>]+>', '', link_match.group(2)).strip()
            title = html_module.unescape(title)
            title = re.sub(r'\s+', ' ', title)

            # 提取摘要（多个可能的标签）
            snippet = ""
            for tag in ['p', 'div', 'span']:
                for m in re.finditer(
                    rf'<{tag}[^>]*class="[^"]*(?:snip|desc|abstract|summary|caption|txt)[^"]*"[^>]*>(.*?)</{tag}>',
                    item, re.DOTALL | re.IGNORECASE
                ):
                    snippet = re.sub(r'<[^>]+>', '', m.group(1)).strip()
                    snippet = html_module.unescape(snippet)
                    snippet = re.sub(r'\s+', ' ', snippet)
                    if snippet:
                        break
                if snippet:
                    break

            # 过滤广告和导航链接
            skip_domains = ['bing.com', 'microsoft.com', 'go.microsoft.com']
            if any(d in url.lower() for d in skip_domains):
                continue

            if title and url:
                results.append({
                    "title": title,
                    "url": url,
                    "snippet": snippet[:200]  # 限制摘要长度
                })

        # 如果结果太多但重复的域名太多，去重
        seen_domains = set()
        deduped = []
        for r in results:
            from urllib.parse import urlparse
            domain = urlparse(r['url']).netloc
            if domain not in seen_domains or len(deduped) < 3:
                seen_domains.add(domain)
                deduped.append(r)
            elif len(deduped) >= max_results:
                break

        return deduped[:max_results]

    def _format_results(self, query: str, engine: str, results: list) -> SkillResult:
        """格式化搜索结果"""
        output = [f"[搜索] \"{query}\" 在 {engine} 上找到 {len(results)} 条结果：\n"]
        for i, r in enumerate(results, 1):
            output.append(
                f"{'-'*50}\n"
                f"{i}. {r['title']}\n"
                f"   链接: {r['url']}\n"
                f"   摘要: {r['snippet']}\n"
            )
        return SkillResult.ok("".join(output))
