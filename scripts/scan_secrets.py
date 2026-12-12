#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
发布前密钥与隐私扫描

用途：在提交 / 打包 / 公开分享之前，扫描仓库中的疑似凭证与个人数据。

用法：
    python scripts/scan_secrets.py .            # 扫描当前目录
    python scripts/scan_secrets.py . --strict   # 私网地址也算失败
    python scripts/scan_secrets.py . -v         # 打印白名单与豁免信息

退出码：0 = 未命中；1 = 命中硬性规则（或 --strict 下的软性规则）。

规则分两档：
- 通用规则（整个仓库）：密钥形态、JWT、Bearer 令牌、国内手机号、私钥；
- 令牌专项规则（included 的第三方语料目录）：npm authToken、AWS 临时凭据 JSON、
  Salesforce 会话、GitHub/Slack/Google 等令牌形态。

为什么语料目录要单独一档：
`skills/lib/src_hunter_references/` 是第三方公开披露报告语料，正文里天然存在大量
示例域名、假手机号、历史 JWT；如果套用全部通用规则会永远失败。但这些历史**令牌**
仍然会被 GitHub push protection 拦截，因此对该目录只跑「令牌形态」规则——一旦命中，
说明上游语料里带了真实令牌，必须替换为 <REDACTED> 再提交。
语料中的历史 PEM 私钥块（多为演示/测试密钥）只提示、不阻断。
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# ── 跳过的目录（按路径分段精确匹配）──
SKIP_DIR_PARTS = {".git", "__pycache__", "node_modules", ".venv", "venv", "build", ".idea", ".vscode"}

# ── 第三方语料目录（只跑令牌专项规则）──
CORPUS_PREFIXES = ("skills/lib/src_hunter_references",)

# ── 豁免的具体文件 ──
SKIP_FILES = {
    "skills/auth_test.py",       # 默认口令测试字典
    "scripts/scan_secrets.py",   # 本脚本自身的规则定义
}

# ── 跳过的大文件与二进制扩展 ──
MAX_BYTES = 2 * 1024 * 1024
BINARY_EXTS = {
    ".pyc", ".pyo", ".pyd", ".so", ".dll", ".exe", ".bin", ".zip", ".gz", ".tar",
    ".7z", ".rar", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
    ".db", ".sqlite", ".sqlite3", ".woff", ".woff2", ".ttf", ".class", ".jar",
}

# ── 硬性规则：命中即失败（通用，全仓库）──
HARD_RULES = [
    ("OpenAI/通用 sk- 密钥", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("AWS AccessKey", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("Slack Token", re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("Bearer 令牌", re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]{24,}=*")),
    ("国内手机号", re.compile(r"(?<![0-9])1[3-9]\d{9}(?![0-9])")),
]

# ── 令牌专项规则：第三方语料目录也适用 ──
TOKEN_RULES = [
    ("npm authToken", re.compile(r"_authToken=[A-Za-z0-9_\-]{16,}")),
    ("npm 令牌", re.compile(r"\bnpm_[A-Za-z0-9]{30,}")),
    ("AWS AccessKeyId(JSON)", re.compile(r'"AccessKeyId"\s*:\s*"(?:AKIA|ASIA)[A-Z0-9]{16}"')),
    ("AWS SecretAccessKey(JSON)", re.compile(r'"SecretAccessKey"\s*:\s*"[A-Za-z0-9/+=]{30,}"')),
    ("AWS 会话令牌(JSON)", re.compile(r'"(?:Token|SessionToken)"\s*:\s*"[A-Za-z0-9/+=]{100,}"')),
    ("Salesforce 会话", re.compile(r"!(?:AQ|AR)[A-Za-z0-9._\-]{30,}")),
    ("GitHub 细粒度令牌", re.compile(r"github_pat_[A-Za-z0-9_]{40,}")),
    ("GitHub 经典令牌", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Facebook 令牌", re.compile(r"\bEAA[A-Za-z0-9]{40,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
]

# ── 私钥块（跨行校验：头部之后必须是 <REDACTED>）──
# 语料允许保留 -----BEGIN/END ... PRIVATE KEY----- 头尾，但块体必须已脱敏；
# JSON 文件中换行是转义的 \n，因此两种形态都接受。
PEM_HEADER_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----")
PEM_REDACTED_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\\n|\s)*<REDACTED>")

# ── 语料目录里的「仅提示」规则 ──
# 目前语料中的 PEM 块已整体脱敏（块体为 <REDACTED>），由上面的「私钥内容」规则兜底，
# 因此这里不保留仅提示项。
CORPUS_SOFT_RULES = []

# ── 软性规则：默认只提示（仅通用扫描时启用）──
SOFT_RULES = [
    ("私网 IPv4", re.compile(r"(?<![0-9.])(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?![0-9.])")),
]


def in_corpus(rel: str) -> bool:
    return any(rel == p or rel.startswith(p + "/") for p in CORPUS_PREFIXES)


def iter_files(root: Path):
    """遍历文本文件，跳过 VCS 目录、豁免文件与大文件"""
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if any(part in SKIP_DIR_PARTS for part in Path(rel).parts):
            continue
        if rel in SKIP_FILES:
            continue
        if path.suffix.lower() in BINARY_EXTS:
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
        except OSError:
            continue
        yield rel, path


def _line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_text(text: str, token_only: bool = False):
    """返回 (硬性命中列表, 软性命中列表)"""
    hard, soft = [], []
    rules = TOKEN_RULES if token_only else (HARD_RULES + TOKEN_RULES)
    for lineno, line in enumerate(text.splitlines(), start=1):
        for label, rule in rules:
            m = rule.search(line)
            if m:
                hard.append((lineno, label, m.group(0)))
        for label, rule in (CORPUS_SOFT_RULES if token_only else SOFT_RULES):
            m = rule.search(line)
            if m:
                soft.append((lineno, label, m.group(0)))

    # 私钥块跨行校验：头部之后必须是 <REDACTED>
    for m in PEM_HEADER_RE.finditer(text):
        window = text[m.start():m.start() + 200]
        if not PEM_REDACTED_RE.match(window):
            hard.append((_line_no(text, m.start()), "私钥内容未脱敏", m.group(0)))
    return hard, soft


def main() -> int:
    parser = argparse.ArgumentParser(description="发布前密钥与隐私扫描")
    parser.add_argument("root", nargs="?", default=".", help="要扫描的目录（默认当前目录）")
    parser.add_argument("--strict", action="store_true", help="把软性规则命中视为失败")
    parser.add_argument("-v", "--verbose", action="store_true", help="输出白名单与豁免信息")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"[ERROR] 不是目录: {root}")
        return 2

    hard_total = 0
    soft_total = 0
    scanned = 0
    corpus_files = 0
    unreadable = 0

    for rel, path in iter_files(root):
        try:
            text = path.read_bytes().decode("utf-8")
        except (UnicodeDecodeError, OSError):
            unreadable += 1
            continue
        scanned += 1
        token_only = in_corpus(rel)
        if token_only:
            corpus_files += 1
        hard, soft = scan_text(text, token_only=token_only)
        for lineno, label, sample in hard:
            hard_total += 1
            print(f"[FAIL] {rel}:{lineno} <{label}> {sample[:80]}")
        for lineno, label, sample in soft:
            soft_total += 1
            print(f"[WARN] {rel}:{lineno} <{label}> {sample[:80]}")

    print()
    print(f"扫描文件: {scanned}（其中第三方语料: {corpus_files}；跳过非 UTF-8 / 不可读: {unreadable}）")
    print(f"硬性命中: {hard_total}")
    print(f"软性命中: {soft_total}")
    if args.verbose:
        print("语料目录（仅令牌规则）: " + ", ".join(CORPUS_PREFIXES))
        print("豁免文件: " + ", ".join(sorted(SKIP_FILES)))

    if hard_total:
        print("\n结果: FAILED —— 请移除上述凭证/个人数据后再发布。")
        return 1
    if args.strict and soft_total:
        print("\n结果: FAILED（--strict）—— 上述私网地址请确认是否为必要示例。")
        return 1
    print("\n结果: PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
