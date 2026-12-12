"""
HTTP Fuzzing Skill - HTTP 模糊测试工具
用于对指定 URL 进行目录扫描或参数值注入测试
"""
import os
import asyncio
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
import requests
from typing import Optional, Dict, Any, List

from framework.skill_base import BaseSkill, SkillResult


class HttpFuzzSkill(BaseSkill):
    """
    HTTP 模糊测试技能
    支持目录路径 Fuzz 和查询参数 Fuzz
    """
    name = "http_fuzz"
    description = "HTTP Fuzzing tool for directory and parameter testing. Supports custom wordlists."
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "Perform HTTP fuzzing against a target URL with a provided wordlist.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target_url": {
                            "type": "string",
                            "description": "Target URL to test (e.g., http://example.com/page or http://example.com/api?id=1)"
                        },
                        "dictionary_path": {
                            "type": "string",
                            "description": "Absolute path to the wordlist file (one item per line)"
                        },
                        "param_name": {
                            "type": "string",
                            "description": "Optional: Parameter name to fuzz (e.g., 'id' in ?id=1). If empty, performs directory/path fuzzing."
                        },
                        "method": {
                            "type": "string",
                            "description": "HTTP Method to use",
                            "enum": ["GET", "POST"],
                            "default": "GET"
                        }
                    },
                    "required": ["target_url", "dictionary_path"]
                }
            }
        }

    def _load_wordlist(self, path: str) -> Optional[List[str]]:
        """Helper function to load the dictionary file."""
        if not os.path.exists(path):
            return None
        
        try:
            with open(path, 'r', encoding='utf-8') as f:
                return [line.strip() for line in f.readlines() if line.strip()]
        except Exception:
            return None

    def _run_sync_fuzz(self, url: str, words: List[str], method: str, param: Optional[str]) -> List[Dict[str, Any]]:
        """Run the actual fuzzing logic synchronously."""
        results = []
        headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
        
        parsed = urlparse(url)
        
        for word in words:
            try:
                new_url = url
                
                if param:
                    # Fuzz parameter value
                    original_params = dict(parse_qs(parsed.query))
                    original_params[param] = [word]
                    encoded_query = urlencode(original_params, doseq=True)
                    new_parsed = parsed._replace(query=encoded_query)
                    new_url = urlunparse(new_parsed)
                else:
                    # Fuzz path/directory
                    path = parsed.path
                    if not path.endswith('/'):
                        path += '/'
                    new_url = urlunparse((*parsed[:4], path + word, parsed[5]))

                resp = requests.request(method, new_url, headers=headers, timeout=5)
                
                status = resp.status_code
                length = len(resp.content)
                
                # Report interesting results (Non-404, 200, 301, etc.)
                if status != 404 and status != 403 and status != 400:
                    results.append({
                        "status": status,
                        "length": length,
                        "word": word,
                        "url": new_url
                    })
                    
            except Exception as e:
                continue
                
        return results

    async def execute(self, target_url: str, dictionary_path: str, 
                      param_name: Optional[str] = None, method: str = "GET") -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(target_url, str):
                target_url = str(target_url)
            if not isinstance(dictionary_path, str):
                dictionary_path = str(dictionary_path)
            if param_name is not None and not isinstance(param_name, str):
                param_name = str(param_name)
            if not isinstance(method, str):
                method = str(method) if method else "GET"

            words = self._load_wordlist(dictionary_path)
            if words is None:
                return SkillResult.fail(f"Dictionary file not found or unreadable: {dictionary_path}")

            print(f"[*] Loaded {len(words)} entries from {dictionary_path}")
            
            # Run synchronous network I/O in executor to avoid blocking event loop
            loop = asyncio.get_event_loop()
            results = await loop.run_in_executor(None, self._run_sync_fuzz, target_url, words, method, param_name)

            if not results:
                return SkillResult.ok("Fuzzing completed. No significant changes detected (mostly 404s).\n\n⚠️ 警告：未发现任何有趣的响应，可能原因：目标使用了WAF保护、字典不匹配、或目标不存在")

            # Format output
            output_lines = [f"[+] Found {len(results)} interesting responses:", "-" * 50]
            for r in results:
                output_lines.append(f"[{r['status']}] {r['word']} (Length: {r['length']}) -> {r['url']}")
            
            final_result = "\n".join(output_lines)
            return SkillResult.ok(final_result)

        except Exception as e:
            return SkillResult.fail(f"Fuzzing execution failed: {str(e)}")
