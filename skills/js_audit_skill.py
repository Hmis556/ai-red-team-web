"""
JS 静态安全审计技能 (JS Audit Skill)

单文件升级版：
- 保持单文件 Skill不做工厂化拆分
- 不新增 SSRF / URL 黑白名单 / 中间件
- 支持二级 JS 侦察 / 递归 JS 提取
- 支持混淆检测
- 支持向 AI 返回结构化 ai_action_hint / next_actions
- 支持 JSON 结构化报告
- 支持置信度、注释降级、占位符过滤
- 支持 JS 加载链
"""

import re
import json
import ssl
import gzip
import math
import asyncio
import urllib.request
import urllib.parse

from collections import defaultdict, Counter, deque
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Tuple, Set

from framework.skill_base import BaseSkill, SkillResult


# ========== 基础配置 ==========

SKILL_VERSION = "2.4.0-single"

DEFAULT_TIMEOUT = 15
DEFAULT_MAX_FILE_SIZE = 5_000_000
DEFAULT_MAX_JS = 20
DEFAULT_MAX_DEPTH = 2
DEFAULT_MAX_CONCURRENCY = 5
DEFAULT_MAX_INLINE_SCRIPTS = 5

STATIC_EXTS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".woff", ".woff2", ".ttf", ".eot", ".ico", ".webp", ".map"
)

PLACEHOLDER_VALUES = {
    "", "password", "passwd", "pwd", "pass", "xxxx", "xxxxxx", "xxxxxxx",
    "changeme", "change_me", "test", "test123", "demo", "sample", "example",
    "placeholder", "null", "undefined", "none", "empty", "todo", "temp",
    "tmp", "admin", "root", "123456", "12345678", "1234567890"
}

DANGEROUS_JS_FUNCTIONS = (
    "eval(",
    "Function(",
    "atob(",
    "btoa(",
    "unescape(",
    "document.write("
)


# ========== 敏感模式库 ==========

PATTERNS = {
    "API_Keys": [
        r'["\'](?:api[_-]?key|apikey|api_secret)["\']?\s*[:=]\s*["\']([A-Za-z0-9_\-]{16,64})["\']',
        r'(?:API_KEY|API_SECRET)\s*=\s*["\']([A-Za-z0-9_\-]{16,64})["\']',
    ],
    "Internal_IPs": [
        r'["\'](https?://(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d+)?[^"\']*)["\']',
    ],
    "Internal_Domains": [
        r'["\'](https?://[^"\']*\.(?:internal|intra|corp|local|dev|staging|test|sandbox|qa)[^"\']*)["\']',
    ],
    "API_Endpoints": [
        r'["\']((?:/api/|/v[1-9]/|/graphql|/rest/|/wp-json/|/rpc/)[^"\']*)["\']',
    ],
    "Cloud_Keys": [
        r'(AKIA[0-9A-Z]{16})',
        r'(sk-[a-zA-Z0-9_\-]{20,})',
    ],
    "DB_Connections": [
        r'(mongodb(?:\+srv)?://[^"\']+)',
        r'(redis://[^"\']+)',
        r'(mysql://[^"\']+)',
        r'(postgres(?:ql)?://[^"\']+)',
    ],
    "JWT_Tokens": [
        r'(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})',
    ],
    "OAuth_Config": [
        r'["\'](client_id|client_secret|redirect_uri)["\']?\s*[:=]\s*["\']([^"\']+)["\']',
    ],
    "Sensitive_Paths": [
        r'["\']((?:/\.git|/\.env|/config|/admin|/dashboard|/debug|/swagger|/api-docs|/phpmyadmin|/_next)[^"\']*)["\']',
    ],
    "Credentials": [
        r'["\'](password|passwd|pwd)["\']?\s*[:=]\s*["\']([^"\']{4,})["\']',
    ],
    "Debug_Comments": [
        r'(TODO|FIXME|HACK|XXX|DEBUG|REMOVE_ME)\b[^\n]*',
    ],
    "Subdomain_Refs": [
        r'["\'](https?://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.([^"\'.]+)(?:[^"\']*))["\']',
    ],
}

SEVERITY = {
    "Internal_IPs": "HIGH",
    "Internal_Domains": "HIGH",
    "API_Keys": "HIGH",
    "Cloud_Keys": "CRITICAL",
    "DB_Connections": "CRITICAL",
    "JWT_Tokens": "CRITICAL",
    "Credentials": "CRITICAL",
    "OAuth_Config": "HIGH",
    "Sensitive_Paths": "MEDIUM",
    "API_Endpoints": "MEDIUM",
    "Subdomain_Refs": "LOW",
    "Debug_Comments": "LOW",
}

CONFIDENCE_ORDER = {
    "HIGH": 0,
    "MEDIUM": 1,
    "LOW": 2,
}

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


# ========== 工具函数 ==========

def _to_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "y", "on")
    return default


def _to_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except Exception:
        return default


def _download(
    url: str,
    timeout: int = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_FILE_SIZE,
    verify_ssl: bool = True
) -> Tuple[Optional[str], Dict[str, Any]]:
    """
    下载 URL 内容。

    不新增 SSRF / URL 黑白名单 / 中间件。
    仅做基础下载健壮性：
    - 超时
    - 大小限制
    - gzip 解压
    - SSL 验证可配置
    """
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "*/*",
        "Accept-Language": "zh-CN,zh;q=0.9",
    }

    try:
        ssl_ctx = ssl.create_default_context()
        if not verify_ssl:
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE

        req = urllib.request.Request(url, headers=headers)
        resp = urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx)

        content_length = resp.headers.get("Content-Length")
        if content_length and content_length.isdigit():
            if int(content_length) > max_bytes:
                return None, {
                    "error": "FILE_TOO_LARGE",
                    "size": int(content_length),
                    "limit": max_bytes,
                }

        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            return None, {
                "error": "FILE_TOO_LARGE",
                "size": f">{max_bytes}",
                "limit": max_bytes,
            }

        content_encoding = resp.headers.get("Content-Encoding", "")
        if content_encoding == "gzip":
            try:
                raw = gzip.decompress(raw)
            except Exception as e:
                return None, {
                    "error": "DECOMPRESS_FAILED",
                    "detail": str(e),
                }

        content = raw.decode("utf-8", errors="ignore")
        meta = {
            "size": len(raw),
            "content_type": resp.headers.get("Content-Type", ""),
        }
        return content, meta

    except Exception as e:
        return None, {
            "error": "DOWNLOAD_FAILED",
            "type": type(e).__name__,
            "detail": str(e),
        }


def _format_download_error(url: str, meta: Any) -> str:
    if isinstance(meta, dict):
        err = meta.get("error", "UNKNOWN")
        if err == "FILE_TOO_LARGE":
            return f"文件过大，已跳过: {url} | limit={meta.get('limit')}"
        if err == "DECOMPRESS_FAILED":
            return f"解压失败: {url} | {meta.get('detail')}"
        return f"下载失败: {url} | {err} | {meta.get('type', '')} | {meta.get('detail', '')}"
    return f"下载失败: {url} — {meta}"


def _norm_url(url: str, base: str) -> str:
    url = url.strip()
    if not url:
        return ""
    try:
        return urllib.parse.urljoin(base, url)
    except Exception:
        return url


def _same_domain(url: str, base: str) -> bool:
    try:
        a = urllib.parse.urlparse(url).netloc.lower()
        b = urllib.parse.urlparse(base).netloc.lower()
        return a == b
    except Exception:
        return False


def _get_line_info(content: str, start: int) -> Tuple[int, str]:
    line_no = content.count("\n", 0, start) + 1
    line_start = content.rfind("\n", 0, start) + 1
    line_end = content.find("\n", start)
    if line_end == -1:
        line_end = len(content)
    line_text = content[line_start:line_end]
    return line_no, line_text


def _in_comment(line_text: str) -> bool:
    s = line_text.strip()
    return s.startswith(("//", "*", "/*", "<!--"))


def _normalize_secret_value(value: str) -> str:
    return value.strip().strip('"\'').lower()


def _is_placeholder(value: str) -> bool:
    v = _normalize_secret_value(value)
    if not v:
        return True
    if v in PLACEHOLDER_VALUES:
        return True
    if re.fullmatch(r'[\*_xX\.\-]{3,}', v):
        return True
    if re.fullmatch(
        r'change(?:_?me)?|pass(?:word)?|test(?:ing)?|demo|sample|example|placeholder|none|null|undefined|empty|todo|temp|tmp',
        v
    ):
        return True
    if len(set(v)) <= 2 and len(v) < 12:
        return True
    return False


def _confidence_for(
    category: str,
    match_text: str,
    in_comment: bool,
    placeholder: bool = False
) -> str:
    if in_comment:
        return "LOW"
    if placeholder:
        return "LOW"

    if category in ("Cloud_Keys", "DB_Connections", "JWT_Tokens"):
        return "HIGH"

    if category in ("API_Keys", "Credentials", "Internal_IPs", "Internal_Domains", "OAuth_Config"):
        if re.search(r'[:=]', match_text):
            return "HIGH"
        return "MEDIUM"

    if category in ("API_Endpoints", "Sensitive_Paths"):
        return "MEDIUM"

    return "LOW"


# ========== JS 引用提取 ==========

JS_REF_PATTERNS = [
    r'<script[^>]+src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
    r'data-main=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
    r'\bimport\s*(?:\(\s*)?["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
    r'\bexport\s+(?:\*|\{[^}]*\})\s+from\s+["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
    r'\brequire\s*\(\s*["\']([^"\']+\.js(?:\?[^"\']*)?)["\']\s*\)',
    r'\.src\s*=\s*["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
    r'document\.write\s*\([^)]*src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']',
    r'["\']((?:https?:)?//[^"\']+\.js(?:\?[^"\']*)?)["\']',
    r'["\']((?:\.{1,2}/|/)[^"\']+\.js(?:\?[^"\']*)?)["\']',
]


def _extract_js_refs(content: str, base_url: str) -> Set[str]:
    """
    从 HTML / JS 内容中提取 JS 引用。
    支持：
    - <script src>
    - data-main
    - import
    - export from
    - require
    - .src =
    - document.write
    - 字符串中的 .js 路径
    """
    refs: Set[str] = set()

    for pattern in JS_REF_PATTERNS:
        for m in re.finditer(pattern, content, re.I):
            raw = m.group(1)
            if not raw:
                continue

            raw = raw.strip()
            if len(raw) > 500:
                continue

            if raw.lower().startswith(("data:", "javascript:", "#", "about:")):
                continue

            norm = _norm_url(raw, base_url)
            if not norm:
                continue

            if norm.startswith(("http://", "https://")):
                refs.add(norm.split("#")[0])

    return refs


def _extract_inline_scripts(html: str, min_len: int = 50, limit: int = 5) -> List[str]:
    scripts: List[str] = []

    pattern = r'<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>'
    for m in re.finditer(pattern, html, re.I | re.S):
        code = m.group(1).strip()

        code = re.sub(r'^\s*<!\[CDATA\[', '', code)
        code = re.sub(r'\]\]>\s*$', '', code)
        code = code.strip()

        if len(code) >= min_len:
            scripts.append(code)

        if len(scripts) >= limit:
            break

    return scripts


# ========== 核心审计 ==========

def _audit_js(
    content: str,
    source_name: str,
    base_url: Optional[str] = None
) -> Tuple[List[Dict[str, Any]], Set[str], Set[str]]:
    """
    审计单个 JS / inline script。

    返回:
    - findings: 结构化发现列表
    - urls: JS 中发现的 URL 引用
    - js_refs: JS 中发现的新 JS 引用，用于二级侦察
    """
    findings: List[Dict[str, Any]] = []
    urls_found: Set[str] = set()
    seen: Set[Tuple[str, int, str]] = set()

    base = base_url or source_name
    js_refs = _extract_js_refs(content, base)

    for cat, patterns in PATTERNS.items():
        for p in patterns:
            for m in re.finditer(p, content, re.I):
                line_no, line_text = _get_line_info(content, m.start())
                match_text = m.group(0)[:200]
                value = match_text

                in_comment = _in_comment(line_text)
                placeholder = False

                if cat == "Credentials" and m.lastindex and m.lastindex >= 2:
                    secret_value = m.group(2)
                    value = secret_value[:150]
                    placeholder = _is_placeholder(secret_value)

                if cat == "OAuth_Config" and m.lastindex and m.lastindex >= 2:
                    value = m.group(2)[:150]

                key = (cat, line_no, match_text)
                if key in seen:
                    continue
                seen.add(key)

                confidence = _confidence_for(
                    category=cat,
                    match_text=match_text,
                    in_comment=in_comment,
                    placeholder=placeholder
                )

                findings.append({
                    "category": cat,
                    "severity": SEVERITY.get(cat, "INFO"),
                    "confidence": confidence,
                    "match": match_text,
                    "value": value,
                    "file": source_name,
                    "line": line_no,
                    "in_comment": in_comment,
                    "possible_placeholder": placeholder,
                })

    for m in re.finditer(r'["\'](https?://[^"\']+)["\']', content):
        u = m.group(1).split("#")[0]
        u_clean = u.split("?")[0]
        if not u_clean.lower().endswith(STATIC_EXTS):
            urls_found.add(u)

    return findings, urls_found, js_refs


# ========== 混淆检测 ==========

def _detect_obfuscation(content: str) -> Dict[str, Any]:
    """
    检测 JS 是否疑似混淆 / 压缩 / 加密。
    注意：压缩不等于混淆，因此使用多指标综合评分。
    """
    indicators: List[str] = []
    score = 0

    if not content:
        return {
            "detected": False,
            "confidence": 0,
            "level": "NONE",
            "indicators": [],
            "counts": {},
        }

    lines = content.splitlines()
    line_count = max(len(lines), 1)
    avg_line_len = sum(len(l) for l in lines) / line_count
    max_line_len = max((len(l) for l in lines), default=0)

    if avg_line_len > 500:
        score += 25
        indicators.append(f"avg_line_length={avg_line_len:.0f}")

    if max_line_len > 5000:
        score += 15
        indicators.append(f"max_line_length={max_line_len}")

    dangerous_counts = {
        fn: content.count(fn)
        for fn in DANGEROUS_JS_FUNCTIONS
    }
    total_dangerous = sum(dangerous_counts.values())

    if total_dangerous > 5:
        score += min(30, total_dangerous * 2)
        indicators.append(f"dangerous_calls={total_dangerous}")

    strings = re.findall(r'["\']([A-Za-z0-9+/=_\-]{32,})["\']', content)
    sample = strings[:100]
    high_entropy_count = 0

    for s in sample:
        freq = Counter(s)
        entropy = -sum((c / len(s)) * math.log2(c / len(s)) for c in freq.values())
        if entropy > 4.5:
            high_entropy_count += 1

    if sample and high_entropy_count / len(sample) > 0.3:
        score += 20
        indicators.append(f"high_entropy_strings={high_entropy_count}/{len(sample)}")

    var_names = re.findall(r'\b(?:var|let|const)\s+([A-Za-z_$][A-Za-z0-9_$]*)', content)
    if var_names and len(var_names) > 50:
        short_vars = sum(1 for v in var_names if len(v) <= 2)
        ratio = short_vars / len(var_names)
        if ratio > 0.7:
            score += 15
            indicators.append(f"short_vars_ratio={ratio:.2f}")

    hex_tokens = len(re.findall(r'0x[0-9a-fA-F]{4,}', content))
    if hex_tokens > 50:
        score += 10
        indicators.append(f"hex_tokens={hex_tokens}")

    control_flow_pattern = r'while\s*\(\s*(?:true|1|!!\[\])\s*\)\s*\{?\s*switch'
    control_flow_hits = len(re.findall(control_flow_pattern, content))
    if control_flow_hits > 3:
        score += 15
        indicators.append("control_flow_flattening")

    score = min(score, 100)

    if score >= 60:
        level = "HIGH"
    elif score >= 35:
        level = "MEDIUM"
    else:
        level = "LOW"

    detected = score >= 40

    return {
        "detected": detected,
        "confidence": score,
        "level": level,
        "indicators": indicators,
        "counts": dangerous_counts,
    }


def _merge_obfuscation(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not items:
        return {
            "detected": False,
            "confidence": 0,
            "level": "NONE",
            "indicators": [],
            "files": [],
            "counts": {},
        }

    detected = any(x.get("detected") for x in items)
    confidence = max(x.get("confidence", 0) for x in items)

    level_order = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}
    level = max(
        (x.get("level", "NONE") for x in items),
        key=lambda k: level_order.get(k, 0)
    )

    indicators: List[str] = []
    for x in items:
        for ind in x.get("indicators", []):
            if ind not in indicators:
                indicators.append(ind)

    files = [
        x.get("file")
        for x in items
        if x.get("detected") and x.get("file")
    ]

    counts = defaultdict(int)
    for x in items:
        for k, v in (x.get("counts") or {}).items():
            counts[k] += v

    return {
        "detected": detected,
        "confidence": confidence,
        "level": level,
        "indicators": indicators[:50],
        "files": files[:50],
        "counts": dict(counts),
    }


# ========== AI 协作提示 ==========

def _build_ai_hints(
    obfuscation: Dict[str, Any],
    stats: Dict[str, Any],
    findings: List[Dict[str, Any]],
    target: str
) -> Tuple[str, List[Dict[str, Any]]]:
    actions: List[Dict[str, Any]] = []
    hint = "NONE"

    if stats.get("large_file_count", 0) > 0:
        hint = "LARGE_FILE_RECOMMENDED_CHUNK_SCAN"
        actions.append({
            "action": "CHUNK_OR_DYNAMIC_SCAN",
            "priority": "MEDIUM",
            "reason": "部分 JS 文件过大，静态正则扫描可能不完整",
            "targets": [target],
            "suggested_methods": [
                "分块下载扫描",
                "浏览器动态加载",
                "捕获运行时 JS"
            ],
        })

    if obfuscation.get("detected"):
        counts = obfuscation.get("counts", {}) or {}
        dynamic_score = (
            counts.get("eval(", 0)
            + counts.get("Function(", 0)
            + counts.get("atob(", 0)
            + counts.get("unescape(", 0)
        )

        if dynamic_score > 5:
            hint = "DYNAMIC_AUDIT_RECOMMENDED"
            actions.append({
                "action": "BROWSER_DYNAMIC_AUDIT",
                "priority": "HIGH",
                "reason": "检测到 eval / Function / atob / unescape 等动态执行特征，正则审计可能遗漏运行时解密内容",
                "targets": obfuscation.get("files", [])[:10] or [target],
                "suggested_methods": [
                    "使用浏览器加载页面",
                    "观察 DevTools Network 中动态加载的 JS",
                    "Hook eval / Function / atob",
                    "提取运行时解密后的 JS 再审计"
                ],
            })
        else:
            if hint == "NONE":
                hint = "DEOBFUSCATION_RECOMMENDED"

            actions.append({
                "action": "DEOBFUSCATE_JS",
                "priority": "HIGH",
                "reason": "检测到 JS 混淆 / 压缩 / 高熵字符串，静态正则扫描可信度下降",
                "targets": obfuscation.get("files", [])[:10] or [target],
                "suggested_tools": [
                    "webcrack",
                    "de4js",
                    "js-deobfuscator",
                    "prettier",
                    "AST explorer"
                ],
            })

    critical_or_high = [
        f for f in findings
        if f.get("severity") in ("CRITICAL", "HIGH")
        and f.get("confidence") == "HIGH"
        and not f.get("possible_placeholder")
        and not f.get("in_comment")
    ]

    if critical_or_high and hint == "NONE":
        hint = "MANUAL_REVIEW_RECOMMENDED"
        actions.append({
            "action": "MANUAL_REVIEW",
            "priority": "HIGH",
            "reason": "发现高置信度敏感信息，建议人工复核或调用后续验证技能",
            "targets": [target],
            "finding_count": len(critical_or_high),
        })

    return hint, actions


# ========== 过滤 / 报告 ==========

def _apply_domain_filter(
    findings: List[Dict[str, Any]],
    urls: Set[str],
    domain_filter: Optional[str]
) -> Tuple[List[Dict[str, Any]], Set[str]]:
    if not domain_filter:
        return findings, urls

    df = domain_filter.lower()

    filtered_findings = []
    for f in findings:
        hay = "\n".join([
            str(f.get("match", "")),
            str(f.get("value", "")),
            str(f.get("file", "")),
        ]).lower()
        if df in hay:
            filtered_findings.append(f)

    filtered_urls = {
        u for u in urls
        if df in u.lower()
    }

    return filtered_findings, filtered_urls


def _dedupe_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, int, str]] = set()
    result = []

    for f in findings:
        key = (
            str(f.get("category", "")),
            str(f.get("file", "")),
            int(f.get("line", 0) or 0),
            str(f.get("match", "")),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(f)

    return result


def _build_summary(
    prefix: str,
    target: str,
    stats: Dict[str, Any],
    findings: List[Dict[str, Any]],
    obfuscation: Dict[str, Any],
    ai_hint: str
) -> str:
    total = len(findings)

    counts = defaultdict(int)
    for f in findings:
        counts[f.get("category", "UNKNOWN")] += 1

    parts = [
        f"[{prefix}] {target}: 发现 {total} 项"
    ]

    js_scanned = stats.get("js_files_scanned", 0)
    js_found = stats.get("js_files_found", 0)
    inline_scanned = stats.get("inline_scripts_scanned", 0)

    meta = []
    if js_found or js_scanned:
        meta.append(f"JS={js_scanned}/{js_found}")
    if inline_scanned:
        meta.append(f"inline={inline_scanned}")

    if total > 0:
        detail = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
        meta.append(detail)

    if obfuscation.get("detected"):
        meta.append(f"混淆={obfuscation.get('confidence', 0)}%")

    if ai_hint and ai_hint != "NONE":
        meta.append(f"AI建议={ai_hint}")

    if meta:
        parts.append(" | ".join(meta))
    else:
        parts.append("未发现明显敏感信息")

    return " | ".join(parts)


def _build_report(
    title: str,
    findings: List[Dict[str, Any]],
    urls: Set[str],
    js_graph: List[Dict[str, Any]],
    obfuscation: Dict[str, Any],
    stats: Dict[str, Any],
    next_actions: List[Dict[str, Any]],
    warnings: List[str]
) -> str:
    grouped = defaultdict(list)
    for f in findings:
        grouped[f.get("category", "UNKNOWN")].append(f)

    total = len(findings)

    parts = []
    parts.append("=" * 70)
    parts.append("  JS 审计报告: " + title)
    parts.append("=" * 70)

    parts.append(
        f"\n总计: {total} 个敏感发现 | {len(urls)} 个 URL 引用"
    )

    if stats:
        parts.append(
            "扫描统计: "
            f"JS发现={stats.get('js_files_found', 0)} | "
            f"JS扫描={stats.get('js_files_scanned', 0)} | "
            f"JS失败={stats.get('js_files_failed', 0)} | "
            f"inline={stats.get('inline_scripts_scanned', 0)} | "
            f"大文件={stats.get('large_file_count', 0)}"
        )

    if warnings:
        parts.append("\n[警告]")
        for w in warnings[:20]:
            parts.append(f"  - {w}")
        if len(warnings) > 20:
            parts.append(f"  ... 还有 {len(warnings) - 20} 条警告")

    if obfuscation and obfuscation.get("detected"):
        parts.append("\n[混淆检测]")
        parts.append(
            f"  检测到混淆/压缩/加密特征 | "
            f"置信度={obfuscation.get('confidence', 0)}% | "
            f"级别={obfuscation.get('level', 'UNKNOWN')}"
        )
        for ind in obfuscation.get("indicators", [])[:20]:
            parts.append(f"  - {ind}")
        for file in obfuscation.get("files", [])[:10]:
            parts.append(f"  - 文件: {file}")

    if total == 0:
        parts.append("\n[安全] 未发现明显敏感信息泄露")
        if obfuscation and obfuscation.get("detected"):
            parts.append(
                "⚠️ 但由于检测到 JS 混淆/压缩，正则审计可信度下降，建议 AI 进行手动或动态审计。"
            )
    else:
        cat_order = [
            "Internal_IPs",
            "Internal_Domains",
            "API_Endpoints",
            "API_Keys",
            "Cloud_Keys",
            "DB_Connections",
            "JWT_Tokens",
            "OAuth_Config",
            "Credentials",
            "Sensitive_Paths",
            "Subdomain_Refs",
            "Debug_Comments",
        ]

        for cat in cat_order:
            items = grouped.get(cat, [])
            if not items:
                continue

            sev = SEVERITY.get(cat, "INFO")
            items = sorted(
                items,
                key=lambda x: (
                    CONFIDENCE_ORDER.get(x.get("confidence", "LOW"), 9),
                    x.get("line", 0)
                )
            )

            parts.append(f"\n[{sev}] {cat} ({len(items)} 项)")

            for item in items[:15]:
                flags = []
                if item.get("in_comment"):
                    flags.append("comment")
                if item.get("possible_placeholder"):
                    flags.append("placeholder")

                flag_txt = f" ({','.join(flags)})" if flags else ""
                parts.append(
                    f"  [{item.get('confidence', '?')}] "
                    f"行{item.get('line', '?')} "
                    f"{item.get('file', '')}: "
                    f"{item.get('match', '')[:150]}"
                    f"{flag_txt}"
                )

            if len(items) > 15:
                parts.append(f"  ... 还有 {len(items) - 15} 项")

    if urls:
        parts.append(f"\n\n[URL 引用] ({len(urls)} 个)")
        for u in sorted(urls)[:20]:
            parts.append(f"  {u}")
        if len(urls) > 20:
            parts.append(f"  ... 还有 {len(urls) - 20} 个")

    if js_graph:
        parts.append(f"\n\n[JS 加载链] ({len(js_graph)} 个节点)")
        for node in js_graph[:30]:
            status = node.get("status", "unknown")
            parts.append(
                f"  depth={node.get('depth', 0)} | {status} | {node.get('url', '')}"
            )
            refs = node.get("refs", [])
            for ref in refs[:10]:
                parts.append(f"    -> {ref}")
            if len(refs) > 10:
                parts.append(f"    ... 还有 {len(refs) - 10} 个引用")
        if len(js_graph) > 30:
            parts.append(f"  ... 还有 {len(js_graph) - 30} 个节点")

    if next_actions:
        parts.append("\n\n[AI 下一步建议]")
        for action in next_actions:
            parts.append(
                f"  - {action.get('action', 'UNKNOWN')} | "
                f"priority={action.get('priority', 'MEDIUM')} | "
                f"{action.get('reason', '')}"
            )

    return "\n".join(parts)


# ========== Skill 主体 ==========

class JsAuditSkill(BaseSkill):
    """
    JS 静态安全审计技能 - 单文件升级版

    支持：
    - 单 JS 文件审计
    - 页面 JS 审计
    - 二级 JS 侦察
    - 混淆检测
    - AI 手动审计提示
    - 结构化 JSON 输出
    """

    name = "js_audit"
    description = (
        "对 JS 文件或网页进行静态安全审计，检测 API Key、内部 IP、数据库连接、JWT Token、"
        "云密钥、敏感路径等敏感信息。支持二级 JS 侦察、混淆检测、AI 手动审计提示和结构化 JSON 报告。"
    )
    version = SKILL_VERSION
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": (
                    "JS 静态安全审计：分析 JS 文件中是否泄露敏感信息。"
                    "支持检测 API Key、内部 IP 地址、内部域名、API 端点、云服务密钥、"
                    "数据库连接串、JWT Token、OAuth 配置、敏感路径、密码凭证、调试注释等。"
                    "支持二级 JS 侦察：自动提取 JS 中再次引入的 JS。"
                    "支持混淆检测，并在正则审计可信度下降时向 AI 返回 ai_action_hint 和 next_actions。"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "url": {
                            "type": "string",
                            "description": "目标 URL。可以是 JS 文件地址，也可以是网页地址"
                        },
                        "page_mode": {
                            "type": "boolean",
                            "description": "是否为整页审计模式。设为 true 时会下载 HTML 并提取其中 JS 进行分析",
                            "default": False
                        },
                        "recursive": {
                            "type": "boolean",
                            "description": "是否启用二级/多级 JS 侦察，自动扫描 JS 中再次引入的 JS",
                            "default": False
                        },
                        "max_js": {
                            "type": "integer",
                            "description": "最多下载分析的外部 JS 文件数",
                            "default": DEFAULT_MAX_JS
                        },
                        "max_depth": {
                            "type": "integer",
                            "description": "递归侦察最大深度。0 表示不递归，1 表示一级 JS，2 表示二级 JS",
                            "default": DEFAULT_MAX_DEPTH
                        },
                        "same_domain_only": {
                            "type": "boolean",
                            "description": "递归侦察时是否只扫描同域 JS，避免扫描 CDN / 第三方 SDK",
                            "default": True
                        },
                        "max_inline": {
                            "type": "integer",
                            "description": "页面模式下最多分析的内联 script 数量",
                            "default": DEFAULT_MAX_INLINE_SCRIPTS
                        },
                        "domain_filter": {
                            "type": "string",
                            "description": "可选，只关注特定域名的结果，例如 example.com"
                        },
                        "report_format": {
                            "type": "string",
                            "description": "报告格式: full / summary / json",
                            "enum": ["full", "summary", "json"],
                            "default": "full"
                        },
                        "verify_ssl": {
                            "type": "boolean",
                            "description": "是否验证 HTTPS 证书。默认 true。自签名环境可设为 false",
                            "default": True
                        },
                        "max_file_size": {
                            "type": "integer",
                            "description": "单个文件最大下载字节数",
                            "default": DEFAULT_MAX_FILE_SIZE
                        },
                        "timeout": {
                            "type": "integer",
                            "description": "HTTP 请求超时时间，单位秒",
                            "default": DEFAULT_TIMEOUT
                        },
                        "max_concurrency": {
                            "type": "integer",
                            "description": "并发下载 JS 的最大数量",
                            "default": DEFAULT_MAX_CONCURRENCY
                        }
                    },
                    "required": ["url"]
                }
            }
        }

    async def execute(
        self,
        url: str,
        page_mode: bool = False,
        recursive: bool = False,
        max_js: int = DEFAULT_MAX_JS,
        max_depth: int = DEFAULT_MAX_DEPTH,
        same_domain_only: bool = True,
        max_inline: int = DEFAULT_MAX_INLINE_SCRIPTS,
        domain_filter: Optional[str] = None,
        report_format: str = "full",
        verify_ssl: bool = True,
        max_file_size: int = DEFAULT_MAX_FILE_SIZE,
        timeout: int = DEFAULT_TIMEOUT,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY
    ) -> SkillResult:
        try:
            if not isinstance(url, str):
                url = str(url)

            page_mode = _to_bool(page_mode, False)
            recursive = _to_bool(recursive, False)
            same_domain_only = _to_bool(same_domain_only, True)
            verify_ssl = _to_bool(verify_ssl, True)

            max_js = max(1, min(_to_int(max_js, DEFAULT_MAX_JS), 100))
            max_depth = max(0, min(_to_int(max_depth, DEFAULT_MAX_DEPTH), 5))
            max_inline = max(0, min(_to_int(max_inline, DEFAULT_MAX_INLINE_SCRIPTS), 20))
            max_file_size = max(100_000, min(_to_int(max_file_size, DEFAULT_MAX_FILE_SIZE), 20_000_000))
            timeout = max(3, min(_to_int(timeout, DEFAULT_TIMEOUT), 60))
            max_concurrency = max(1, min(_to_int(max_concurrency, DEFAULT_MAX_CONCURRENCY), 10))

            if domain_filter is not None and not isinstance(domain_filter, str):
                domain_filter = str(domain_filter)

            if not isinstance(report_format, str):
                report_format = "full"
            report_format = report_format.lower()
            if report_format not in ("full", "summary", "json"):
                report_format = "full"

            if page_mode:
                return await self._audit_page(
                    url=url,
                    max_js=max_js,
                    max_depth=max_depth,
                    recursive=recursive,
                    same_domain_only=same_domain_only,
                    max_inline=max_inline,
                    domain_filter=domain_filter,
                    report_format=report_format,
                    verify_ssl=verify_ssl,
                    max_file_size=max_file_size,
                    timeout=timeout,
                    max_concurrency=max_concurrency
                )
            else:
                return await self._audit_single_js(
                    url=url,
                    recursive=recursive,
                    max_js=max_js,
                    max_depth=max_depth,
                    same_domain_only=same_domain_only,
                    domain_filter=domain_filter,
                    report_format=report_format,
                    verify_ssl=verify_ssl,
                    max_file_size=max_file_size,
                    timeout=timeout,
                    max_concurrency=max_concurrency
                )

        except Exception as e:
            return self._fail(
                report_format=report_format if isinstance(report_format, str) else "full",
                message="JS 审计执行失败",
                detail=f"{type(e).__name__}: {e}"
            )

    def _fail(
        self,
        report_format: str,
        message: str,
        detail: Optional[str] = None
    ) -> SkillResult:
        if report_format == "json":
            return SkillResult.fail(json.dumps({
                "skill": self.name,
                "version": self.version,
                "error": message,
                "detail": detail,
            }, ensure_ascii=False, indent=2))

        if detail:
            return SkillResult.fail(f"{message}: {detail}")
        return SkillResult.fail(message)

    async def _download_async(
        self,
        url: str,
        timeout: int,
        max_file_size: int,
        verify_ssl: bool
    ) -> Tuple[Optional[str], Dict[str, Any]]:
        """
        使用 asyncio.to_thread 包装同步下载，降低对事件循环的阻塞。
        不引入第三方 HTTP 库，保持单文件与低依赖。
        """
        try:
            return await asyncio.to_thread(
                _download,
                url,
                timeout,
                max_file_size,
                verify_ssl
            )
        except AttributeError:
            loop = asyncio.get_event_loop()
            return await loop.run_in_executor(
                None,
                _download,
                url,
                timeout,
                max_file_size,
                verify_ssl
            )

    async def _scan_external_js(
        self,
        initial_urls: List[str],
        entry_url: str,
        recursive: bool,
        max_depth: int,
        max_js: int,
        same_domain_only: bool,
        verify_ssl: bool,
        max_file_size: int,
        timeout: int,
        max_concurrency: int
    ) -> Tuple[
        List[Dict[str, Any]],
        Set[str],
        List[Dict[str, Any]],
        List[Dict[str, Any]],
        Dict[str, Any],
        List[str]
    ]:
        """
        扫描外部 JS 队列，支持二级侦察。
        """
        all_findings: List[Dict[str, Any]] = []
        all_urls: Set[str] = set()
        js_graph: List[Dict[str, Any]] = []
        obfuscations: List[Dict[str, Any]] = []
        warnings: List[str] = []

        stats = {
            "js_files_found": 0,
            "js_files_scanned": 0,
            "js_files_failed": 0,
            "large_file_count": 0,
            "inline_scripts_scanned": 0,
        }

        visited: Set[str] = set()
        queue: deque = deque()

        for u in initial_urls:
            if not u:
                continue
            if u in visited:
                continue
            if len(visited) >= max_js:
                break
            visited.add(u)
            queue.append((u, 1, entry_url))

        sem = asyncio.Semaphore(max_concurrency)

        while queue:
            batch = []
            while queue and len(batch) < max_concurrency:
                batch.append(queue.popleft())

            if not batch:
                break

            async def _fetch(item: Tuple[str, int, str]):
                async with sem:
                    target_url, depth, parent = item
                    content, meta = await self._download_async(
                        target_url,
                        timeout,
                        max_file_size,
                        verify_ssl
                    )
                    return item, content, meta

            results = await asyncio.gather(
                *[_fetch(item) for item in batch],
                return_exceptions=True
            )

            for res in results:
                if isinstance(res, Exception):
                    stats["js_files_failed"] += 1
                    warnings.append(f"下载任务异常: {res}")
                    continue

                item, content, meta = res
                target_url, depth, parent = item

                if content is None:
                    stats["js_files_failed"] += 1

                    if isinstance(meta, dict) and meta.get("error") == "FILE_TOO_LARGE":
                        stats["large_file_count"] += 1
                        warnings.append(_format_download_error(target_url, meta))
                    else:
                        warnings.append(_format_download_error(target_url, meta))

                    js_graph.append({
                        "url": target_url,
                        "parent": parent,
                        "depth": depth,
                        "status": "failed",
                        "refs": [],
                    })
                    continue

                stats["js_files_scanned"] += 1

                findings, urls, refs = _audit_js(
                    content=content,
                    source_name=target_url,
                    base_url=target_url
                )

                all_findings.extend(findings)
                all_urls.update(urls)

                obf = _detect_obfuscation(content)
                obf["file"] = target_url
                obfuscations.append(obf)

                next_refs: List[str] = []

                if recursive and depth < max_depth:
                    for ref in refs:
                        if ref in visited:
                            continue
                        if same_domain_only and not _same_domain(ref, entry_url):
                            continue
                        if len(visited) >= max_js:
                            break

                        visited.add(ref)
                        queue.append((ref, depth + 1, target_url))
                        next_refs.append(ref)

                js_graph.append({
                    "url": target_url,
                    "parent": parent,
                    "depth": depth,
                    "status": "ok",
                    "refs": sorted(next_refs),
                })

        stats["js_files_found"] = len(visited)

        return all_findings, all_urls, js_graph, obfuscations, stats, warnings

    async def _audit_single_js(
        self,
        url: str,
        recursive: bool,
        max_js: int,
        max_depth: int,
        same_domain_only: bool,
        domain_filter: Optional[str],
        report_format: str,
        verify_ssl: bool,
        max_file_size: int,
        timeout: int,
        max_concurrency: int
    ) -> SkillResult:
        content, meta = await self._download_async(
            url,
            timeout,
            max_file_size,
            verify_ssl
        )

        if content is None:
            return self._fail(
                report_format=report_format,
                message="JS 文件下载失败",
                detail=_format_download_error(url, meta)
            )

        findings, urls, refs = _audit_js(
            content=content,
            source_name=url,
            base_url=url
        )

        obf = _detect_obfuscation(content)
        obf["file"] = url
        obfuscations = [obf]

        js_graph = [{
            "url": url,
            "parent": None,
            "depth": 0,
            "status": "ok",
            "refs": sorted(refs),
        }]

        stats = {
            "js_files_found": 1,
            "js_files_scanned": 1,
            "js_files_failed": 0,
            "large_file_count": 0,
            "inline_scripts_scanned": 0,
        }

        warnings: List[str] = []

        if recursive and max_depth > 0:
            initial_refs = [r for r in refs if r != url]

            if same_domain_only:
                initial_refs = [r for r in initial_refs if _same_domain(r, url)]

            if initial_refs:
                (
                    ext_findings,
                    ext_urls,
                    ext_graph,
                    ext_obfs,
                    ext_stats,
                    ext_warnings
                ) = await self._scan_external_js(
                    initial_urls=initial_refs,
                    entry_url=url,
                    recursive=recursive,
                    max_depth=max_depth,
                    max_js=max_js,
                    same_domain_only=same_domain_only,
                    verify_ssl=verify_ssl,
                    max_file_size=max_file_size,
                    timeout=timeout,
                    max_concurrency=max_concurrency
                )

                findings.extend(ext_findings)
                urls.update(ext_urls)
                obfuscations.extend(ext_obfs)
                js_graph.extend(ext_graph)
                warnings.extend(ext_warnings)

                stats["js_files_found"] += ext_stats.get("js_files_found", 0)
                stats["js_files_scanned"] += ext_stats.get("js_files_scanned", 0)
                stats["js_files_failed"] += ext_stats.get("js_files_failed", 0)
                stats["large_file_count"] += ext_stats.get("large_file_count", 0)

        return self._format_result(
            target=url,
            mode="single_js",
            report_format=report_format,
            findings=findings,
            urls=urls,
            js_graph=js_graph,
            obfuscations=obfuscations,
            stats=stats,
            warnings=warnings,
            domain_filter=domain_filter
        )

    async def _audit_page(
        self,
        url: str,
        max_js: int,
        max_depth: int,
        recursive: bool,
        same_domain_only: bool,
        max_inline: int,
        domain_filter: Optional[str],
        report_format: str,
        verify_ssl: bool,
        max_file_size: int,
        timeout: int,
        max_concurrency: int
    ) -> SkillResult:
        html, meta = await self._download_async(
            url,
            timeout,
            max_file_size,
            verify_ssl
        )

        if html is None:
            return self._fail(
                report_format=report_format,
                message="页面下载失败",
                detail=_format_download_error(url, meta)
            )

        inline_scripts = _extract_inline_scripts(
            html,
            min_len=50,
            limit=max_inline
        )

        inline_findings: List[Dict[str, Any]] = []
        inline_urls: Set[str] = set()
        inline_obfuscations: List[Dict[str, Any]] = []

        for i, script in enumerate(inline_scripts, 1):
            name = f"inline_{i}"
            f, u, _ = _audit_js(
                content=script,
                source_name=name,
                base_url=url
            )
            inline_findings.extend(f)
            inline_urls.update(u)

            obf = _detect_obfuscation(script)
            obf["file"] = name
            inline_obfuscations.append(obf)

        initial_js_urls = sorted(_extract_js_refs(html, url))

        if same_domain_only:
            initial_js_urls = [
                u for u in initial_js_urls
                if _same_domain(u, url)
            ]

        initial_js_urls = initial_js_urls[:max_js]

        (
            ext_findings,
            ext_urls,
            js_graph,
            ext_obfuscations,
            stats,
            warnings
        ) = await self._scan_external_js(
            initial_urls=initial_js_urls,
            entry_url=url,
            recursive=recursive,
            max_depth=max_depth,
            max_js=max_js,
            same_domain_only=same_domain_only,
            verify_ssl=verify_ssl,
            max_file_size=max_file_size,
            timeout=timeout,
            max_concurrency=max_concurrency
        )

        all_findings = inline_findings + ext_findings
        all_urls = inline_urls | ext_urls
        obfuscations = inline_obfuscations + ext_obfuscations

        stats["inline_scripts_scanned"] = len(inline_scripts)

        return self._format_result(
            target=url,
            mode="page",
            report_format=report_format,
            findings=all_findings,
            urls=all_urls,
            js_graph=js_graph,
            obfuscations=obfuscations,
            stats=stats,
            warnings=warnings,
            domain_filter=domain_filter
        )

    def _format_result(
        self,
        target: str,
        mode: str,
        report_format: str,
        findings: List[Dict[str, Any]],
        urls: Set[str],
        js_graph: List[Dict[str, Any]],
        obfuscations: List[Dict[str, Any]],
        stats: Dict[str, Any],
        warnings: List[str],
        domain_filter: Optional[str]
    ) -> SkillResult:
        findings, urls = _apply_domain_filter(
            findings=findings,
            urls=urls,
            domain_filter=domain_filter
        )

        findings = _dedupe_findings(findings)
        obfuscation = _merge_obfuscation(obfuscations)

        stats = dict(stats or {})
        stats["total_findings"] = len(findings)
        stats["unique_urls"] = len(urls)

        ai_hint, next_actions = _build_ai_hints(
            obfuscation=obfuscation,
            stats=stats,
            findings=findings,
            target=target
        )

        if report_format == "json":
            payload = {
                "skill": self.name,
                "version": self.version,
                "target": target,
                "mode": mode,
                "scan_time": datetime.now(timezone.utc).astimezone().isoformat(),
                "stats": stats,
                "findings": findings,
                "urls": sorted(urls)[:500],
                "js_graph": js_graph[:200],
                "obfuscation": obfuscation,
                "ai_action_hint": ai_hint,
                "next_actions": next_actions,
                "warnings": warnings[:100],
            }
            return SkillResult.ok(json.dumps(payload, ensure_ascii=False, indent=2))

        if report_format == "summary":
            summary = _build_summary(
                prefix="JS审计-页面" if mode == "page" else "JS审计",
                target=target,
                stats=stats,
                findings=findings,
                obfuscation=obfuscation,
                ai_hint=ai_hint
            )
            return SkillResult.ok(summary)

        report = _build_report(
            title=f"{target}",
            findings=findings,
            urls=urls,
            js_graph=js_graph,
            obfuscation=obfuscation,
            stats=stats,
            next_actions=next_actions,
            warnings=warnings
        )

        return SkillResult.ok(report)

