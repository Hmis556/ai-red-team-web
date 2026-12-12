"""
GUI 多窗格界面 — 基于 tkinter（优化版 v2.0）
- 动态技能分类   - 状态栏   - 右键复制菜单
- 输入历史        - 键盘快捷键 - Text 行数限制
- 自适应轮询      - 异常恢复   - 流式输出支持
"""
import json
import logging
import queue
import re
import threading
import time
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox
from typing import Optional, List, Callable

logger = logging.getLogger(__name__)

# ─── 颜色主题 ─────────────────────────────────────────

COLORS = {
    "bg": "#1e1e2e",
    "fg": "#cdd6f4",
    "pane_bg": "#181825",
    "border": "#313244",
    "accent": "#89b4fa",
    "green": "#a6e3a1",
    "red": "#f38ba8",
    "yellow": "#f9e2af",
    "cyan": "#94e2d5",
    "purple": "#cba6f7",
    "input_bg": "#313244",
    "title_bg": "#45475a",
    "status_bg": "#11111b",
    "dim": "#6c7086",
}

# ─── 工具函数 ──────────────────────────────────────────

def _ts() -> str:
    return time.strftime("%H:%M:%S")

# ─── 动态技能分类 ──────────────────────────────────────

def classify_skill(name: str, skill_manager=None) -> str:
    """动态分类技能（技能名精确匹配优先，描述模糊匹配兜底）"""
    # ── 精确分类：按技能名前缀/关键词 ──
    FILE_NAMES = {"read_file", "write_file", "append_file", "list_directory", "delete_file"}
    NET_NAMES = {"web_fetch", "web_search", "ws_test"}
    AUTH_NAMES = {"api_login", "browser_login", "auth_request", "credential_manage", "auth_test"}
    SYS_NAMES = {"run_command", "run_python"}

    if name in FILE_NAMES:
        return "file"
    if name in NET_NAMES:
        return "net"
    if name in AUTH_NAMES:
        return "auth"
    if name in SYS_NAMES:
        return "system"

    # ── 安全/工具类技能 ──
    SEC_NAME_PATTERNS = {"asset_scan", "js_audit", "http_fuzz", "vuln_point_detect",
                         "exploit_verify", "info_gather_v2"}
    if name in SEC_NAME_PATTERNS:
        return "security"

    # ── 描述兜底 ──
    if skill_manager and hasattr(skill_manager, 'get_skill'):
        skill = skill_manager.get_skill(name)
        if skill:
            desc = getattr(skill, 'description', '').lower()
            if any(kw in desc for kw in ('文件', '目录', '读写', '追加')):
                return "file"
            if any(kw in desc for kw in ('命令', '执行 python', '系统命令')):
                return "system"
            if any(kw in desc for kw in ('搜索', '网页', 'fetch', 'websocket')):
                return "net"
            if any(kw in desc for kw in ('登录', '凭证', '认证管理', '密码', 'token')):
                return "auth"
            if any(kw in desc for kw in ('审计', '扫描', 'fuzz', '漏洞', 'exploit', 'xss', 'sqli', 'ssrf')):
                return "security"
    return "other"


# ─── 可滚动文本窗格 ───────────────────────────────────

class LogPane(ttk.Frame):
    """带滚动条、标签颜色、行数限制、右键菜单的文本显示窗格"""

    MAX_LINES = 5000

    def __init__(self, parent, title: str, tag_colors: dict = None):
        super().__init__(parent)
        self.title = title
        self.tag_colors = tag_colors or {}
        self._line_count = 0
        self._md_buf = ""         # 流式 MD 缓冲区
        self._md_in_block = False # 流式 MD 代码块状态
        self._build()
        self._bind_context_menu()

    def _build(self):
        title_bar = tk.Frame(self, bg=COLORS["title_bg"], height=26)
        title_bar.pack(fill=tk.X)
        title_bar.pack_propagate(False)
        lbl = tk.Label(title_bar, text=f"  {self.title}  ",
                       bg=COLORS["title_bg"], fg=COLORS["fg"],
                       font=("Microsoft YaHei UI", 9, "bold"))
        lbl.pack(side=tk.LEFT)

        frame = tk.Frame(self, bg=COLORS["border"])
        frame.pack(fill=tk.BOTH, expand=True, padx=1, pady=(0, 1))

        self.text = tk.Text(frame, bg=COLORS["pane_bg"], fg=COLORS["fg"],
                            font=("Consolas", 10), wrap=tk.WORD,
                            relief=tk.FLAT, borderwidth=0,
                            padx=6, pady=4,
                            state=tk.DISABLED,
                            cursor="arrow",
                            undo=False, maxundo=0)
        self.text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        scrollbar = tk.Scrollbar(frame, command=self.text.yview,
                                 bg=COLORS["border"], troughcolor=COLORS["pane_bg"])
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.text.configure(yscrollcommand=scrollbar.set)

        # 注册标签颜色
        tags_cfg = {
            "ts": COLORS["border"], "user": COLORS["cyan"], "ai": COLORS["green"],
            "system": COLORS["purple"], "info": COLORS["accent"], "warn": COLORS["yellow"],
            "error": COLORS["red"], "ok": COLORS["green"], "fail": COLORS["red"],
            "running": COLORS["yellow"], "file": COLORS["accent"], "net": COLORS["purple"],
            "security": COLORS["red"], "auth": COLORS["yellow"], "system_tag": COLORS["green"],
            "dim": COLORS["border"], "normal": COLORS["fg"],
            "thinking": COLORS["yellow"], "stream": COLORS["green"],
        }
        for tag_name, color in tags_cfg.items():
            self.text.tag_configure(tag_name, foreground=color)
        for tag_name, color in self.tag_colors.items():
            self.text.tag_configure(tag_name, foreground=color)

        # ── Markdown 样式标签 ──
        md_font = ("Consolas", 10)
        self.text.tag_configure("md_h1", font=("Consolas", 14, "bold"),
                                foreground=COLORS["accent"], spacing1=6, spacing3=4)
        self.text.tag_configure("md_h2", font=("Consolas", 12, "bold"),
                                foreground=COLORS["accent"], spacing1=4, spacing3=3)
        self.text.tag_configure("md_h3", font=("Consolas", 11, "bold"),
                                foreground=COLORS["cyan"], spacing1=3, spacing3=2)
        self.text.tag_configure("md_bold", font=("Consolas", 10, "bold"))
        self.text.tag_configure("md_italic", font=("Consolas", 10, "italic"))
        self.text.tag_configure("md_code", font=("Consolas", 9),
                                background="#313244", foreground=COLORS["green"])
        self.text.tag_configure("md_code_block", font=("Consolas", 9),
                                background="#11111b", foreground=COLORS["green"],
                                lmargin1=16, lmargin2=16, spacing1=2, spacing3=2)
        self.text.tag_configure("md_link", font=md_font, foreground=COLORS["accent"],
                                underline=True)
        self.text.tag_configure("md_quote", foreground=COLORS["dim"],
                                lmargin1=16, lmargin2=16, font=("Consolas", 10, "italic"))
        self.text.tag_configure("md_hr", font=md_font, foreground=COLORS["border"],
                                spacing1=4, spacing3=4)
        self.text.tag_configure("md_list", font=md_font, lmargin1=20, lmargin2=24)

    def _bind_context_menu(self):
        """绑定右键菜单"""
        menu = tk.Menu(self.text, tearoff=0, bg=COLORS["input_bg"], fg=COLORS["fg"],
                       activebackground=COLORS["accent"], activeforeground=COLORS["bg"],
                       font=("Microsoft YaHei UI", 9))
        menu.add_command(label="复制 (Ctrl+C)", command=self._copy_selection)
        menu.add_command(label="全选 (Ctrl+A)", command=self._select_all)
        menu.add_separator()
        menu.add_command(label="清空", command=self.clear)

        def show_menu(event):
            try:
                menu.tk_popup(event.x_root, event.y_root)
            finally:
                menu.grab_release()
        self.text.bind("<Button-3>", show_menu)
        self.text.bind("<Button-2>", show_menu)
        self.text.bind("<Control-c>", lambda e: self._copy_selection())
        self.text.bind("<Control-a>", lambda e: self._select_all())

    def _copy_selection(self):
        try:
            sel = self.text.get(tk.SEL_FIRST, tk.SEL_LAST)
            if sel:
                self.text.clipboard_clear()
                self.text.clipboard_append(sel)
        except tk.TclError:
            pass

    def _select_all(self):
        self.text.tag_add(tk.SEL, "1.0", tk.END)
        self.text.mark_set(tk.INSERT, "1.0")
        self.text.see(tk.INSERT)

    def _trim_if_needed(self):
        if self._line_count > self.MAX_LINES:
            excess = self._line_count - self.MAX_LINES
            self.text.configure(state=tk.NORMAL)
            for _ in range(min(excess, 500)):
                self.text.delete("1.0", "2.0")
            self._line_count = self.MAX_LINES
            self.text.configure(state=tk.DISABLED)

    def append(self, text: str, tags: list = None):
        """追加一行（线程安全，智能滚动，行数限制）"""
        if tags is None:
            tags = ["normal"]
        self.text.configure(state=tk.NORMAL)
        at_bottom = self.text.yview()[1] >= 0.95
        self.text.insert(tk.END, text + "\n", tags)
        self._line_count += 1
        self._trim_if_needed()
        if at_bottom:
            self.text.see(tk.END)
        self.text.configure(state=tk.DISABLED)

    def append_stream(self, text: str, tags: list = None):
        """追加文本（流式: 不换行）"""
        if tags is None:
            tags = ["stream"]
        self.text.configure(state=tk.NORMAL)
        at_bottom = self.text.yview()[1] >= 0.95
        self.text.insert(tk.END, text, tags)
        if at_bottom:
            self.text.see(tk.END)
        self.text.configure(state=tk.DISABLED)

    def start_stream_block(self):
        """开始流式块"""
        self.text.configure(state=tk.NORMAL)
        self.text.insert(tk.END, "\nAI: ", ["ai"])
        self.text.see(tk.END)
        self.text.configure(state=tk.DISABLED)

    def append_markdown(self, md_text: str):
        """渲染 Markdown 文本（行级解析，内联格式）"""
        self.text.configure(state=tk.NORMAL)
        at_bottom = self.text.yview()[1] >= 0.95

        # 预处理：拆分行
        lines = md_text.split("\n")
        in_code_block = False
        i = 0

        while i < len(lines):
            line = lines[i]
            self._line_count += 1

            # 代码块边界
            if line.strip().startswith("```"):
                if not in_code_block:
                    in_code_block = True
                    i += 1
                    continue
                else:
                    in_code_block = False
                    i += 1
                    continue

            # 代码块内容
            if in_code_block:
                self.text.insert(tk.END, line + "\n", ["md_code_block"])
                i += 1
                continue

            # 空行
            if not line.strip():
                self.text.insert(tk.END, "\n")
                i += 1
                continue

            # 标题
            h1 = re.match(r'^# (.+)$', line)
            h2 = re.match(r'^## (.+)$', line)
            h3 = re.match(r'^### (.+)$', line)
            if h1:
                self.text.insert(tk.END, h1.group(1) + "\n", ["md_h1"])
                i += 1; continue
            if h2:
                self.text.insert(tk.END, h2.group(1) + "\n", ["md_h2"])
                i += 1; continue
            if h3:
                self.text.insert(tk.END, h3.group(1) + "\n", ["md_h3"])
                i += 1; continue

            # 水平线
            if re.match(r'^[-*_]{3,}\s*$', line):
                self.text.insert(tk.END, "─" * 40 + "\n", ["md_hr"])
                i += 1; continue

            # 引用
            bq = re.match(r'^>\s?(.*)$', line)
            if bq:
                self.text.insert(tk.END, "▎" + bq.group(1) + "\n", ["md_quote"])
                i += 1; continue

            # 无序列表
            ul = re.match(r'^[\-\*\+]\s+(.+)$', line)
            if ul:
                self._insert_inline_md("  • " + ul.group(1) + "\n", ["md_list"])
                i += 1; continue

            # 有序列表
            ol = re.match(r'^\d+[\.\)]\s+(.+)$', line)
            if ol:
                self._insert_inline_md("  " + ol.group(0) + "\n", ["md_list"])
                i += 1; continue

            # 普通行（含内联格式）
            self._insert_inline_md(line + "\n")
            i += 1

        self._trim_if_needed()
        if at_bottom:
            self.text.see(tk.END)
        self.text.configure(state=tk.DISABLED)

    def _insert_inline_md(self, text: str, base_tags: list = None):
        """解析内联 Markdown 格式（粗体/斜体/代码/链接）并插入"""
        tags_at_pos = []
        if base_tags:
            tags_at_pos.append((0, len(text), base_tags))

        # 匹配内联代码 `code`
        for m in re.finditer(r'`([^`]+?)`', text):
            tags_at_pos.append((m.start(), m.end(), ["md_code"]))

        # 匹配粗体 **text**
        for m in re.finditer(r'\*\*(.+?)\*\*', text):
            tags_at_pos.append((m.start(), m.end(), ["md_bold"]))

        # 匹配斜体 *text*（但不匹配 **）
        for m in re.finditer(r'(?<!\*)\*([^*\n]+?)\*(?!\*)', text):
            tags_at_pos.append((m.start(), m.end(), ["md_italic"]))

        # 匹配斜体 _text_
        for m in re.finditer(r'(?<!_)_([^_\n]+?)_(?!_)', text):
            tags_at_pos.append((m.start(), m.end(), ["md_italic"]))

        # 匹配链接 [text](url)
        for m in re.finditer(r'\[([^\]]+)\]\(([^\)]+)\)', text):
            link_text = m.group(1)
            link_url = m.group(2)
            # 替换为纯文本链接
            text = text[:m.start()] + link_text + text[m.end():]
            # 调整后续匹配位置
            offset = len(link_text) - (m.end() - m.start())
            tags_at_pos.append((m.start(), m.start() + len(link_text), ["md_link"]))

        # 插入文本并应用标签
        start_idx = self.text.index(tk.END)
        self.text.insert(tk.END, text)

        for t_start, t_end, t_tags in tags_at_pos:
            try:
                self.text.tag_add(" ".join(t_tags),
                                  f"{start_idx}+{t_start}c",
                                  f"{start_idx}+{t_end}c")
            except tk.TclError:
                pass

    def clear(self):
        self.text.configure(state=tk.NORMAL)
        self.text.delete("1.0", tk.END)
        self._line_count = 0
        self._md_buf = ""
        self._md_in_block = False
        self.text.configure(state=tk.DISABLED)

    # ── 流式 Markdown 渲染 ──

    def start_md_stream(self):
        """开始流式 MD 块"""
        self._md_buf = ""
        self._md_in_block = False
        self.text.configure(state=tk.NORMAL)
        self.text.insert(tk.END, "\nAI: ", ["ai"])
        self.text.see(tk.END)
        self.text.configure(state=tk.DISABLED)

    def append_md_chunk(self, chunk: str):
        """追加流式 MD 文本块：缓存直到完整行再渲染"""
        self._md_buf += chunk
        # 找到完整的行（以 \n 结尾的）
        while "\n" in self._md_buf:
            nl = self._md_buf.index("\n")
            line = self._md_buf[:nl]
            self._md_buf = self._md_buf[nl + 1:]
            self._render_md_line(line)

    def flush_md_stream(self):
        """冲刷流式 MD 缓冲区：渲染剩余内容"""
        if self._md_buf:
            self._render_md_line(self._md_buf)
            self._md_buf = ""
        self._md_in_block = False

    def _render_md_line(self, line: str):
        """渲染单行 Markdown（从 append_markdown 提取的公共逻辑）"""
        self.text.configure(state=tk.NORMAL)
        at_bottom = self.text.yview()[1] >= 0.95
        self._line_count += 1

        stripped = line.strip()

        # 代码块边界
        if stripped.startswith("```"):
            if not self._md_in_block:
                self._md_in_block = True
            else:
                self._md_in_block = False
            self.text.configure(state=tk.DISABLED)
            return

        # 代码块内容
        if self._md_in_block:
            self.text.insert(tk.END, line + "\n", ["md_code_block"])
            self._trim_if_needed()
            if at_bottom: self.text.see(tk.END)
            self.text.configure(state=tk.DISABLED)
            return

        # 空行
        if not stripped:
            self.text.insert(tk.END, "\n")
            self.text.configure(state=tk.DISABLED)
            return

        # 标题
        h1 = re.match(r'^# (.+)$', line)
        h2 = re.match(r'^## (.+)$', line)
        h3 = re.match(r'^### (.+)$', line)
        if h1:
            self.text.insert(tk.END, h1.group(1) + "\n", ["md_h1"])
        elif h2:
            self.text.insert(tk.END, h2.group(1) + "\n", ["md_h2"])
        elif h3:
            self.text.insert(tk.END, h3.group(1) + "\n", ["md_h3"])
        # 水平线
        elif re.match(r'^[-*_]{3,}\s*$', line):
            self.text.insert(tk.END, "─" * 40 + "\n", ["md_hr"])
        # 引用
        elif (bq := re.match(r'^>\s?(.*)$', line)):
            self.text.insert(tk.END, "▎" + bq.group(1) + "\n", ["md_quote"])
        # 无序列表
        elif (ul := re.match(r'^[\-\*\+]\s+(.+)$', line)):
            self._insert_inline_md("  • " + ul.group(1) + "\n", ["md_list"])
        # 有序列表
        elif (ol := re.match(r'^\d+[\.\)]\s+(.+)$', line)):
            self._insert_inline_md("  " + ol.group(0) + "\n", ["md_list"])
        # 普通行
        else:
            self._insert_inline_md(line + "\n")

        self._trim_if_needed()
        if at_bottom: self.text.see(tk.END)
        self.text.configure(state=tk.DISABLED)


# ─── 主 GUI ───────────────────────────────────────────

class AppGUI:
    """GUI 主窗口（v2.0）"""

    def __init__(self, on_send=None, on_cancel=None, skill_manager=None,
                 enable_markdown: bool = False):
        self.on_send = on_send
        self.on_cancel_cb = on_cancel
        self.skill_manager = skill_manager
        self.enable_markdown = enable_markdown
        self._update_queue: queue.Queue = queue.Queue()
        self._running = True
        self._idle_cycles = 0
        self._input_history: List[str] = []
        self._history_index = -1
        self._cancelled = False
        self._command_handler: Optional[Callable] = None

        self._build_window()
        self._start_polling()

    # ── 窗口构建 ──

    def _build_window(self):
        self.root = tk.Tk()
        self.root.title("红队AI Agent Framework v2.0")
        self.root.geometry("1200x850")
        self.root.minsize(900, 650)
        self.root.configure(bg=COLORS["bg"])

        # ── 垂直 PanedWindow（可拖动分隔线）──
        self.v_pane = tk.PanedWindow(self.root, orient=tk.VERTICAL,
                                      bg=COLORS["border"], sashwidth=3,
                                      sashrelief=tk.FLAT)
        self.v_pane.pack(fill=tk.BOTH, expand=True, padx=6, pady=(6, 0))

        # 上部：4个信息窗格
        panes_frame = tk.Frame(self.v_pane, bg=COLORS["bg"])
        self.v_pane.add(panes_frame, stretch="always", minsize=300)
        panes_frame.grid_rowconfigure(0, weight=3)
        panes_frame.grid_rowconfigure(1, weight=2)
        panes_frame.grid_columnconfigure(0, weight=3)
        panes_frame.grid_columnconfigure(1, weight=2)

        # 对话窗格（左上）
        conv_frame = tk.Frame(panes_frame, bg=COLORS["bg"])
        conv_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 2), pady=(0, 2))
        self.conv_pane = LogPane(conv_frame, "对话")
        self.conv_pane.pack(fill=tk.BOTH, expand=True)

        # 日志窗格（右上）
        log_frame = tk.Frame(panes_frame, bg=COLORS["bg"])
        log_frame.grid(row=0, column=1, sticky="nsew", padx=(2, 0), pady=(0, 2))
        self.log_pane = LogPane(log_frame, "日志")
        self.log_pane.pack(fill=tk.BOTH, expand=True)

        # 技能窗格（左下）
        skill_frame = tk.Frame(panes_frame, bg=COLORS["bg"])
        skill_frame.grid(row=1, column=0, sticky="nsew", padx=(0, 2), pady=(2, 0))
        self.skill_pane = LogPane(skill_frame, "技能调用")
        self.skill_pane.pack(fill=tk.BOTH, expand=True)

        # 网络/文件窗格（右下）
        filenet_frame = tk.Frame(panes_frame, bg=COLORS["bg"])
        filenet_frame.grid(row=1, column=1, sticky="nsew", padx=(2, 0), pady=(2, 0))
        self.filenet_pane = LogPane(filenet_frame, "网络 / 文件")
        self.filenet_pane.pack(fill=tk.BOTH, expand=True)

        # 下部：输入区域
        input_outer = tk.Frame(self.v_pane, bg=COLORS["bg"])
        self.v_pane.add(input_outer, stretch="never", minsize=70)
        input_outer.grid_rowconfigure(0, weight=0)
        input_outer.grid_columnconfigure(0, weight=1)

        # 自适应输入框高度
        self.input_height = 3
        self.input_text = tk.Text(input_outer, bg=COLORS["input_bg"], fg=COLORS["fg"],
                                   font=("Consolas", 11), wrap=tk.WORD,
                                   relief=tk.FLAT, borderwidth=0,
                                   insertbackground=COLORS["fg"],
                                   selectbackground=COLORS["accent"],
                                   height=self.input_height, padx=8, pady=6,
                                   undo=True, maxundo=30)
        self.input_text.grid(row=0, column=0, sticky="ew", padx=(0, 6))

        # 快捷键绑定
        self.input_text.bind("<Control-Return>", self._on_send)
        self.input_text.bind("<Alt-Return>", self._on_send)
        self.input_text.bind("<Up>", self._on_history_up)
        self.input_text.bind("<Down>", self._on_history_down)
        self.input_text.bind("<Escape>", self._on_cancel_evt)

        self.root.bind("<Control-l>", lambda e: self.clear_all_panes())
        self.root.bind("<Control-n>", lambda e: self._send_command("/new"))
        self.root.bind("<Escape>", self._on_cancel_evt)

        # 窗口大小变化时自适应输入框高度
        self.root.bind("<Configure>", self._on_resize)

        # 按钮
        btn_frame = tk.Frame(input_outer, bg=COLORS["bg"])
        btn_frame.grid(row=0, column=1, sticky="ns")

        self.send_btn = tk.Button(btn_frame, text="发送", command=self._on_send_click,
                                   bg=COLORS["accent"], fg=COLORS["bg"],
                                   font=("Microsoft YaHei UI", 10, "bold"),
                                   relief=tk.FLAT, cursor="hand2",
                                   activebackground="#74c7ec", activeforeground=COLORS["bg"],
                                   width=8)
        self.send_btn.pack(pady=(0, 4))

        self.cancel_btn = tk.Button(btn_frame, text="取消", command=self._on_cancel_click,
                                     bg=COLORS["red"], fg=COLORS["bg"],
                                     font=("Microsoft YaHei UI", 9),
                                     relief=tk.FLAT, cursor="hand2",
                                     activebackground="#eba0ac", activeforeground=COLORS["bg"],
                                     width=8, state=tk.DISABLED)
        self.cancel_btn.pack()

        # 状态栏
        self._build_status_bar()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_status_bar(self):
        status_frame = tk.Frame(self.root, bg=COLORS["status_bg"], height=24)
        status_frame.pack(fill=tk.X, side=tk.BOTTOM, padx=6, pady=(0, 4))
        status_frame.pack_propagate(False)

        self.status_var = tk.StringVar(value="就绪 | Ctrl+Enter 发送 | ↑↓ 历史 | Esc 取消 | Ctrl+N 新会话")
        status_label = tk.Label(status_frame, textvariable=self.status_var,
                                 bg=COLORS["status_bg"], fg=COLORS["dim"],
                                 font=("Microsoft YaHei UI", 8), anchor=tk.W)
        status_label.pack(side=tk.LEFT, fill=tk.X, padx=8)

        self.status_right = tk.StringVar(value="")
        status_r = tk.Label(status_frame, textvariable=self.status_right,
                             bg=COLORS["status_bg"], fg=COLORS["dim"],
                             font=("Consolas", 8), anchor=tk.E)
        status_r.pack(side=tk.RIGHT, padx=8)

    # ── 自适应布局 ──

    def _on_resize(self, event):
        """窗口大小变化时自适应输入框行数"""
        # 只响应根窗口的 resize
        if event.widget != self.root:
            return
        new_height = 2 if event.height < 700 else 3
        if new_height != self.input_height:
            self.input_height = new_height
            self.input_text.configure(height=new_height)

    # ── 线程安全队列轮询 ──

    def _start_polling(self):
        def _poll():
            try:
                processed = 0
                while True:
                    func, args = self._update_queue.get_nowait()
                    try:
                        func(*args)
                    except Exception as e:
                        logger.warning(f"GUI 回调异常: {e}")
                    processed += 1
                self._idle_cycles = 0
            except queue.Empty:
                self._idle_cycles += 1
            if self._running:
                interval = 200 if self._idle_cycles > 20 else 50
                self.root.after(interval, _poll)
        self.root.after(50, _poll)

    def _schedule(self, func, *args):
        self._update_queue.put((func, args))

    # ── 状态栏 ──

    def set_status(self, text: str):
        self._schedule(self.status_var.set, text)

    def set_status_right(self, text: str):
        self._schedule(self.status_right.set, text)

    # ── 按钮状态 ──

    def set_processing(self, processing: bool):
        if processing:
            self._cancelled = False  # 重置取消标志
            self._schedule(self.send_btn.configure, {"state": tk.DISABLED})
            self._schedule(self.cancel_btn.configure, {"state": tk.NORMAL})
            self.set_status("⏳ AI 思考中...")
            self.set_status_right("")
        else:
            self._schedule(self.send_btn.configure, {"state": tk.NORMAL})
            self._schedule(self.cancel_btn.configure, {"state": tk.DISABLED})
            self.set_status("就绪 | Ctrl+Enter 发送 | ↑↓ 历史 | Esc 取消 | Ctrl+N 新会话")

    # ── 输入历史 ──

    def _on_history_up(self, event):
        if not self._input_history:
            return "break"
        if self._history_index == -1:
            self._history_index = len(self._input_history) - 1
        elif self._history_index > 0:
            self._history_index -= 1
        self.input_text.delete("1.0", tk.END)
        self.input_text.insert("1.0", self._input_history[self._history_index])
        return "break"

    def _on_history_down(self, event):
        if not self._input_history:
            return "break"
        if self._history_index < len(self._input_history) - 1:
            self._history_index += 1
            self.input_text.delete("1.0", tk.END)
            self.input_text.insert("1.0", self._input_history[self._history_index])
        else:
            self._history_index = -1
            self.input_text.delete("1.0", tk.END)
        return "break"

    # ── 数据推送方法 ──

    def add_user_msg(self, content: str):
        self._schedule(self.conv_pane.append, f">>> {content}", ["user"])

    def add_ai_msg(self, content: str):
        if self.enable_markdown:
            self._schedule(self.conv_pane.append_markdown, f"AI:\n{content}")
        else:
            self._schedule(self.conv_pane.append, f"AI: {content}", ["ai"])

    def toggle_markdown(self) -> bool:
        """切换 Markdown 渲染，返回新状态"""
        self.enable_markdown = not self.enable_markdown
        state = "开启" if self.enable_markdown else "关闭"
        self.add_system_msg(f"📝 Markdown 渲染已{state}")
        return self.enable_markdown

    def add_system_msg(self, content: str):
        self._schedule(self.conv_pane.append, content, ["system"])

    def add_log(self, level: str, msg: str):
        tag = level.lower() if level.lower() in ("info", "warn", "error") else "info"
        self._schedule(self.log_pane.append, f"{_ts()} [{level}] {msg}", [tag])

    def add_skill_call(self, name: str, args: dict):
        cat = classify_skill(name, self.skill_manager)
        items = list(args.items())
        arg_str = ", ".join(f"{k}={str(v)[:50]}" for k, v in items[:4])
        if len(items) > 4:
            arg_str += f", ...(+{len(items)-4})"
        self._schedule(self.skill_pane.append, f"{_ts()} > {name}  {arg_str}", [cat])
        if cat in ("file", "net"):
            self._schedule(self.filenet_pane.append, f"{_ts()} > {name}  {arg_str}", [cat])

    def add_skill_result(self, name: str, success: bool, summary: str = ""):
        tag = "ok" if success else "fail"
        status = "OK" if success else "FAIL"
        summ = (summary or "")[:200]
        self._schedule(self.skill_pane.append, f"  [{status}] {summ}", [tag])
        if classify_skill(name, self.skill_manager) in ("file", "net"):
            self._schedule(self.filenet_pane.append, f"  [{status}] {summ}", [tag])

    # ── 流式输出 ──

    def start_stream(self):
        self._cancelled = False
        if self.enable_markdown:
            self._schedule(self.conv_pane.start_md_stream)
            self._schedule(self.log_pane.append, f"{_ts()} [INFO] AI 开始响应 (MD流式)...", ["info"])
        else:
            self._schedule(self.conv_pane.start_stream_block)
            self._schedule(self.log_pane.append, f"{_ts()} [INFO] AI 开始响应...", ["info"])

    def add_stream_chunk(self, chunk: str):
        if self.enable_markdown:
            self._schedule(self.conv_pane.append_md_chunk, chunk)
        else:
            self._schedule(self.conv_pane.append_stream, chunk, ["stream"])

    def end_stream(self):
        if self.enable_markdown:
            self._schedule(self.conv_pane.flush_md_stream)
        self._schedule(self.conv_pane.append, "", ["normal"])
        self._schedule(self.log_pane.append, f"{_ts()} [INFO] AI 响应完成", ["info"])

    def is_cancelled(self) -> bool:
        return self._cancelled

    # ── 输入处理 ──

    def _get_input(self) -> str:
        return self.input_text.get("1.0", "end-1c").strip()

    def _clear_input(self):
        self.input_text.delete("1.0", tk.END)
        self.input_text.focus_set()

    def _on_send(self, event=None):
        self._on_send_click()
        return "break"

    def _on_cancel_evt(self, event=None):
        self._on_cancel_click()
        return "break"

    def _on_send_click(self):
        text = self._get_input()
        if not text:
            return
        if not self._input_history or self._input_history[-1] != text:
            self._input_history.append(text)
            if len(self._input_history) > 200:
                self._input_history.pop(0)
        self._history_index = -1
        self._clear_input()
        self.add_user_msg(text)
        if text.startswith("/"):
            self._handle_command(text)
        elif self.on_send:
            self.set_processing(True)
            # 直接调用回调（由外部负责异步/线程管理）
            self.on_send(text)

    def _on_cancel_click(self):
        self._cancelled = True
        self.set_processing(False)
        self.add_log("WARN", "用户取消了当前操作")
        self.add_system_msg("⏹ 已取消")
        if self.on_cancel_cb:
            try:
                self.on_cancel_cb()
            except Exception:
                pass

    def _send_command(self, cmd: str):
        self.add_user_msg(cmd)
        self._handle_command(cmd)

    def _handle_command(self, cmd: str):
        if self._command_handler:
            self._command_handler(cmd)

    def set_command_handler(self, handler: Callable):
        self._command_handler = handler

    # ── 清空 ──

    def clear_all_panes(self):
        self._schedule(self.conv_pane.clear)
        self._schedule(self.log_pane.clear)
        self._schedule(self.skill_pane.clear)
        self._schedule(self.filenet_pane.clear)
        self._schedule(self.conv_pane.append, "已清空所有窗格", ["system"])

    # ── 生命周期 ──

    def _on_close(self):
        self._running = False
        try:
            self.root.destroy()
        except Exception:
            pass

    def run(self):
        self.input_text.focus_set()
        self.root.mainloop()

    def close(self):
        self._on_close()

    @property
    def running(self) -> bool:
        return self._running


# ─── 并行任务监控窗口 ───────────────────────────────────

class TaskCard(ttk.Frame):
    """单个子任务的卡片组件"""

    CARD_WIDTH = 340
    CARD_HEIGHT = 130

    STATUS_ICONS = {
        "pending": ("⏳", COLORS["dim"]),
        "running": ("🔄", COLORS["yellow"]),
        "retrying": ("🔁", COLORS["yellow"]),
        "done": ("✅", COLORS["green"]),
        "failed": ("❌", COLORS["red"]),
        "rolled_back": ("↩", COLORS["purple"]),
        "cancelled": ("⏹", COLORS["dim"]),
    }

    def __init__(self, parent, task_data: dict):
        super().__init__(parent, relief=tk.FLAT, borderwidth=1)
        self.configure(style="Card.TFrame")
        self.task_id = task_data.get("id", "")
        self.task_name = task_data.get("name", "?")
        self._status = "pending"
        self._progress = 0.0
        self._build(task_data)

    def _build(self, data: dict):
        # 标题栏
        header = tk.Frame(self, bg=COLORS["title_bg"], height=28)
        header.pack(fill=tk.X)
        header.pack_propagate(False)

        self.status_lbl = tk.Label(
            header, text="⏳", bg=COLORS["title_bg"], fg=COLORS["dim"],
            font=("Segoe UI Symbol", 12)
        )
        self.status_lbl.pack(side=tk.LEFT, padx=(6, 2))

        self.name_lbl = tk.Label(
            header, text=self.task_name[:28], bg=COLORS["title_bg"],
            fg=COLORS["fg"], font=("Microsoft YaHei UI", 9, "bold"),
            anchor=tk.W
        )
        self.name_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.retry_lbl = tk.Label(
            header, text="", bg=COLORS["title_bg"], fg=COLORS["dim"],
            font=("Consolas", 8)
        )
        self.retry_lbl.pack(side=tk.RIGHT, padx=6)

        # 内容区
        body = tk.Frame(self, bg=COLORS["pane_bg"])
        body.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)

        # 进度条
        self.progress_var = tk.DoubleVar(value=0.0)
        self.progress_bar = ttk.Progressbar(
            body, variable=self.progress_var, mode="determinate",
            style="Task.Horizontal.TProgressbar"
        )
        self.progress_bar.pack(fill=tk.X, padx=6, pady=(6, 2))

        # 信息行
        info_frame = tk.Frame(body, bg=COLORS["pane_bg"])
        info_frame.pack(fill=tk.X, padx=6)

        self.info_lbl = tk.Label(
            info_frame, text="等待中...", bg=COLORS["pane_bg"],
            fg=COLORS["dim"], font=("Consolas", 8),
            anchor=tk.W, wraplength=self.CARD_WIDTH - 20, justify=tk.LEFT
        )
        self.info_lbl.pack(fill=tk.X)

        # 时间
        self.time_lbl = tk.Label(
            body, text="", bg=COLORS["pane_bg"], fg=COLORS["border"],
            font=("Consolas", 7), anchor=tk.W
        )
        self.time_lbl.pack(fill=tk.X, padx=6, pady=(0, 4))

    def update_status(self, data: dict):
        """根据推送数据更新卡片显示"""
        status = data.get("status", self._status)
        progress = data.get("progress", 0.0)
        msg = data.get("progress_msg", "")
        retry = data.get("retry_count", 0)
        duration = data.get("duration", 0)
        error = data.get("error", "")
        result = data.get("result_summary", "")

        self._status = status
        self._progress = progress

        icon, color = self.STATUS_ICONS.get(status, ("❓", COLORS["dim"]))
        self.status_lbl.configure(text=icon, fg=color)
        self.progress_var.set(progress * 100)

        # 信息文本
        texts = []
        if msg:
            texts.append(msg)
        if error:
            texts.append(error[:100])
        if result:
            texts.append(result[:80])
        display = " | ".join(texts) if texts else {
            "pending": "等待中...",
            "running": "运行中...",
            "done": "完成 ✓",
            "failed": "失败 ✗",
            "retrying": "重试中...",
            "rolled_back": "已回退",
            "cancelled": "已取消",
        }.get(status, status)

        self.info_lbl.configure(text=display[:150])

        # 重试标记
        if retry > 0:
            self.retry_lbl.configure(text=f"🔄×{retry}")
        elif status == "done":
            self.retry_lbl.configure(text="")
        elif status == "failed":
            self.retry_lbl.configure(text="")

        # 耗时
        if duration > 0:
            self.time_lbl.configure(text=f"耗时: {duration:.1f}s")

        # 颜色反馈
        bg_map = {
            "done": "#1a3a1a", "failed": "#3a1a1a",
            "running": "#2a2a1a", "retrying": "#2a2a1a",
            "rolled_back": "#2a1a3a",
        }
        if status in bg_map:
            self.configure(style="")
            # tkinter 限制，通过配置 bg 间接实现
            try:
                self.info_lbl.configure(bg=bg_map[status])
            except Exception:
                pass


class TaskMonitorWindow:
    """并行任务监控窗口（Toplevel）"""

    def __init__(self, group_name: str, group_id: str, total_tasks: int,
                 on_cancel: Callable = None):
        self.group_id = group_id
        self.group_name = group_name
        self.on_cancel = on_cancel
        self._closed = False
        self._cancelled = False
        self._cards: Dict[str, TaskCard] = {}
        self._update_queue: queue.Queue = queue.Queue()
        self._running = True

        self._build_window(group_name, total_tasks)
        self._start_polling()

        # 注册事件总线
        from skills.parallel_task_skill import event_bus
        event_bus.register_queue(group_id, self._update_queue)

    def _build_window(self, group_name: str, total_tasks: int):
        self.win = tk.Toplevel()
        self.win.title(f"📊 {group_name}")
        self.win.geometry("750x550")
        self.win.minsize(450, 350)
        self.win.configure(bg=COLORS["bg"])

        # ── 顶部统计栏 ──
        top_bar = tk.Frame(self.win, bg=COLORS["status_bg"], height=36)
        top_bar.pack(fill=tk.X, padx=4, pady=(4, 2))
        top_bar.pack_propagate(False)

        self.summary_var = tk.StringVar(
            value=f"总计: {total_tasks} | ✅0 | ❌0 | ↩0 | ⏹0"
        )
        tk.Label(top_bar, textvariable=self.summary_var,
                 bg=COLORS["status_bg"], fg=COLORS["fg"],
                 font=("Consolas", 10)).pack(side=tk.LEFT, padx=8)

        self.time_var = tk.StringVar(value="⏱ 0.0s")
        tk.Label(top_bar, textvariable=self.time_var,
                 bg=COLORS["status_bg"], fg=COLORS["dim"],
                 font=("Consolas", 9)).pack(side=tk.RIGHT, padx=8)

        self.cancel_btn = tk.Button(
            top_bar, text="取消全部", command=self._on_cancel,
            bg=COLORS["red"], fg=COLORS["bg"],
            font=("Microsoft YaHei UI", 9, "bold"),
            relief=tk.FLAT, cursor="hand2", padx=10,
            activebackground="#eba0ac"
        )
        self.cancel_btn.pack(side=tk.RIGHT, padx=4)

        # ── 卡片网格区域（Canvas + Scrollbar）──
        canvas_frame = tk.Frame(self.win, bg=COLORS["bg"])
        canvas_frame.pack(fill=tk.BOTH, expand=True, padx=4, pady=2)

        self.canvas = tk.Canvas(canvas_frame, bg=COLORS["bg"],
                                 highlightthickness=0)
        scrollbar = tk.Scrollbar(canvas_frame, orient=tk.VERTICAL,
                                  command=self.canvas.yview)
        self.card_frame = tk.Frame(self.canvas, bg=COLORS["bg"])

        self.card_frame.bind("<Configure>",
                              lambda e: self.canvas.configure(
                                  scrollregion=self.canvas.bbox("all")))

        self.canvas_window = self.canvas.create_window(
            (0, 0), window=self.card_frame, anchor="nw")

        self.canvas.configure(yscrollcommand=scrollbar.set)
        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # 鼠标滚轮 — 绑定到 canvas 和 card_frame（非全局）
        def _on_mousewheel(event):
            self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        def _bind_scroll(widget):
            widget.bind("<MouseWheel>", _on_mousewheel)
        _bind_scroll(self.canvas)
        _bind_scroll(self.card_frame)
        # 同时绑定到 window 自身（用于在日志区滚动）
        self.win.bind("<MouseWheel>", _on_mousewheel, add="+")

        # Canvas 宽度跟随
        self.canvas.bind("<Configure>", self._on_canvas_resize)

        # ── 日志区 ──
        log_frame = tk.Frame(self.win, bg=COLORS["bg"])
        log_frame.pack(fill=tk.X, padx=4, pady=(2, 4))

        self.log_text = tk.Text(log_frame, bg=COLORS["pane_bg"],
                                 fg=COLORS["dim"],
                                 font=("Consolas", 8), wrap=tk.WORD,
                                 relief=tk.FLAT, borderwidth=0,
                                 height=5, padx=6, pady=3,
                                 state=tk.DISABLED)
        self.log_text.pack(fill=tk.X)

        self.win.protocol("WM_DELETE_WINDOW", self._on_close)

    def _on_canvas_resize(self, event):
        """Canvas 宽度适配"""
        w = event.width
        self.canvas.itemconfig(self.canvas_window, width=w)

    def add_log(self, msg: str):
        """添加日志"""
        ts = time.strftime("%H:%M:%S")
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.insert(tk.END, f"[{ts}] {msg}\n")
        self.log_text.see(tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def _start_polling(self):
        """轮询更新队列"""
        def _poll():
            try:
                while True:
                    update = self._update_queue.get_nowait()
                    self._process_update(update)
            except queue.Empty:
                pass
            if self._running:
                self.win.after(100, _poll)
        self.win.after(100, _poll)

    def _process_update(self, update: dict):
        """处理更新消息"""
        if self._closed:
            return

        utype = update.get("type", "")
        if utype == "task_update":
            task_data = update.get("task", {})
            tid = task_data.get("id", "")

            if tid not in self._cards:
                # 新卡片
                card = TaskCard(self.card_frame, task_data)
                self._cards[tid] = card
                card.pack(fill=tk.X, padx=3, pady=2)
                self.add_log(f"任务启动: {task_data.get('name', '?')}")

            self._cards[tid].update_status(task_data)

            # 日志
            status = task_data.get("status", "")
            name = task_data.get("name", "?")
            if status == "done":
                self.add_log(f"✅ {name} 完成")
            elif status == "failed":
                self.add_log(f"❌ {name} 失败: {task_data.get('error', '')[:80]}")
            elif status == "retrying":
                self.add_log(f"🔁 {name} 重试中 ({task_data.get('retry_count', 0)})")
            elif status == "rolled_back":
                self.add_log(f"↩ {name} 已回退")
            elif status == "cancelled":
                self.add_log(f"⏹ {name} 已取消")

            # 更新统计
            self._update_summary()

        elif utype == "group_done":
            self.add_log("━" * 40)
            self.add_log("📊 全部任务执行完毕")
            total = update.get("total", 0)
            ok = update.get("succeeded", 0)
            fail = update.get("failed", 0)
            rb = update.get("rolled_back", 0)
            dur = update.get("duration", 0)
            self.summary_var.set(
                f"总计: {total} | ✅{ok} | ❌{fail} | ↩{rb} | ⏱ {dur:.1f}s"
            )
            self.cancel_btn.configure(state=tk.DISABLED, text="已完成")

        elif utype == "rollback_start":
            self.add_log("⚠️ 触发全量回退...")

        elif utype == "rollback_done":
            self.add_log("↩ 回退操作完成")

    def _update_summary(self):
        """更新顶部统计"""
        done = sum(1 for c in self._cards.values() if c._status == "done")
        failed = sum(1 for c in self._cards.values() if c._status == "failed")
        rb = sum(1 for c in self._cards.values() if c._status == "rolled_back")
        cancelled = sum(1 for c in self._cards.values() if c._status == "cancelled")
        total = len(self._cards)
        self.summary_var.set(
            f"总计: {total} | ✅{done} | ❌{failed} | ↩{rb} | ⏹{cancelled}"
        )

    def has_task(self, task_id: str) -> bool:
        return task_id in self._cards

    def _on_cancel(self):
        self._cancelled = True
        self.add_log("⏹ 用户取消全部任务")
        if self.on_cancel:
            self.on_cancel(self.group_id)
        self.cancel_btn.configure(state=tk.DISABLED, text="已取消")

    def _on_close(self):
        self._closed = True
        self._running = False
        # 解绑鼠标滚轮
        try:
            self.win.unbind("<MouseWheel>")
            self.canvas.unbind("<MouseWheel>")
            self.card_frame.unbind("<MouseWheel>")
        except Exception:
            pass
        from skills.parallel_task_skill import event_bus
        event_bus.unregister_queue(self.group_id)
        try:
            self.win.destroy()
        except Exception:
            pass

    def close(self):
        self._on_close()
