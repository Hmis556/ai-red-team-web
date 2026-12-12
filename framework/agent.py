"""
核心 Agent - 协调 OpenAI API 调用、技能执行、对话管理和记忆压缩
"""
import json
import logging
import os
import re
import threading
from datetime import datetime
from typing import Dict, List, Optional, Any, Callable, Tuple

from openai import AsyncOpenAI

from framework.conversation import Conversation, ConversationManager, Message
from framework.skill_base import SkillResult
from framework import context as session_context

logger = logging.getLogger(__name__)


def _robust_json_parse(raw: str) -> Tuple[Optional[Dict], Optional[str]]:
    """
    健壮的 JSON 解析器，处理 AI 生成的各种畸形 JSON
    专门处理大段含代码/特殊字符的 content 字段
    返回 (parsed_dict, error_message)
    """
    if not raw or not raw.strip():
        return None, "参数为空"

    text = raw.strip()
    fixes = []

    # ---- 尝试 1: 标准解析 ----
    try:
        return json.loads(text), None
    except json.JSONDecodeError:
        pass

    # ---- 尝试 2: 提取代码块/JSON 对象 ----
    json_match = re.search(r'```(?:json)?\s*([\s\S]*?)```', text)
    if json_match:
        text = json_match.group(1).strip()
        fixes.append("提取代码块")
        try:
            return json.loads(text), None
        except json.JSONDecodeError:
            pass

    start = text.find('{')
    end = text.rfind('}')
    if start >= 0 and end > start:
        text = text[start:end + 1]
        fixes.append("提取{}")
        try:
            return json.loads(text), None
        except json.JSONDecodeError:
            pass

    # ---- 尝试 3: 手动逐字段提取（最可靠） ----
    # 不再依赖正则匹配整个 JSON，而是逐个提取已知字段
    try:
        result = {}
        pos = 0

        while pos < len(text):
            # 找下一个 key
            key_match = re.search(r'"([^"]+)"\s*:', text[pos:])
            if not key_match:
                break

            key = key_match.group(1)
            val_start = pos + key_match.end()

            # 跳过空白和冒号
            while val_start < len(text) and text[val_start] in ' \t\n\r':
                val_start += 1

            if val_start >= len(text):
                break

            if text[val_start] == '"':
                # 字符串值：找到匹配的结束引号
                # 如果是 content 字段，使用智能引号匹配（处理内容中的非转义引号）
                val_end = val_start + 1
                while val_end < len(text):
                    c = text[val_end]
                    if c == '\\':
                        val_end += 2  # 跳过转义序列
                        continue
                    if c == '"':
                        # 可能是结束引号，检查后面的字符
                        after = ''
                        peek = val_end + 1
                        while peek < len(text) and text[peek] in ' \t\n\r':
                            peek += 1
                        if peek < len(text):
                            after = text[peek]
                        # 如果后面是 , 或 } 则是真正的结束引号
                        if after in (',', '}', ']', ':', ''):
                            break
                        # 否则是内容中的引号，继续
                    val_end += 1

                value = text[val_start + 1:val_end]
                # 反转义
                value = value.replace('\\n', '\n').replace('\\r', '\r')
                value = value.replace('\\t', '\t').replace('\\"', '"')
                value = value.replace('\\\\', '\\')
                result[key] = value
                pos = val_end + 1

            elif text[val_start] == '{':
                # 对象值：找到匹配的 }
                depth = 1
                val_end = val_start + 1
                while val_end < len(text) and depth > 0:
                    if text[val_end] == '{':
                        depth += 1
                    elif text[val_end] == '}':
                        depth -= 1
                    val_end += 1
                result[key] = text[val_start:val_end]
                pos = val_end

            elif text[val_start] == '[':
                # 数组值：找到匹配的 ]
                depth = 1
                val_end = val_start + 1
                while val_end < len(text) and depth > 0:
                    if text[val_end] == '[':
                        depth += 1
                    elif text[val_end] == ']':
                        depth -= 1
                    val_end += 1
                result[key] = text[val_start:val_end]
                pos = val_end

            else:
                # 数字/bool/null：读到逗号或括号
                val_end = val_start
                while val_end < len(text) and text[val_end] not in ',}\n':
                    val_end += 1
                try:
                    raw_val = text[val_start:val_end].strip()
                    if raw_val.lower() == 'true':
                        result[key] = True
                    elif raw_val.lower() == 'false':
                        result[key] = False
                    elif raw_val.lower() == 'null':
                        result[key] = None
                    elif '.' in raw_val:
                        result[key] = float(raw_val)
                    else:
                        result[key] = int(raw_val)
                except (ValueError, TypeError):
                    result[key] = text[val_start:val_end].strip()
                pos = val_end

        if result:
            fixes.append(f"逐字段提取({len(result)}个)")
            return result, None

    except Exception:
        pass

    # ---- 尝试 4: 针对 write_file 的应急正则（content 取到行尾或 }） ----
    try:
        fp_m = re.search(r'"file_path"\s*:\s*"([^"]*)"', text)
        ct_m = re.search(r'"content"\s*:\s*(".*?)(?:",\s*"|"\s*})', text, re.DOTALL)
        if fp_m:
            result = {"file_path": fp_m.group(1)}
            if ct_m:
                raw_val = ct_m.group(1)
                # 去掉开头的引号
                if raw_val.startswith('"'):
                    raw_val = raw_val[1:]
                result["content"] = raw_val
            fixes.append("应急正则提取")
            return result, None
    except Exception:
        pass

    # 全部失败
    return None, (
        f"JSON 解析失败（尝试{len(fixes)}种修复: {', '.join(fixes) or '无'}）"
    )

# ── 工具调用网络/文件面板提取器 ─────────────────────────────
def _summarize_tool_for_filenet(tool_name: str, tool_args: dict) -> tuple:
    """
    根据技能名称和参数，提取 (category, target, operation) 供 filenet 面板展示。
    category: "HTTP" | "FILE" | "CMD" | "SCAN" | "WS" | "OTHER"
    target:   URL、文件路径或描述
    operation: 方法名或动作（GET/POST/READ/WRITE/LIST/DELETE/RUN …）
    """
    category = "OTHER"
    target = ""
    operation = ""

    name_lower = tool_name.lower()

    # ── HTTP 请求类 ──
    if name_lower in ("web_fetch", "web_search"):
        category = "HTTP"
        operation = "GET" if name_lower == "web_fetch" else "SEARCH"
        target = tool_args.get("url", "") or tool_args.get("query", "")

    elif name_lower == "http_fuzz":
        category = "HTTP"
        operation = "FUZZ"
        target = tool_args.get("target_url", "")

    elif name_lower == "api_unauth":
        category = "HTTP"
        operation = "UNAUTH"
        target = tool_args.get("target", "")

    elif name_lower == "auth_test":
        category = "HTTP"
        operation = "AUTH"
        target = tool_args.get("target", "")

    elif name_lower == "exploit_verify":
        category = "HTTP"
        operation = "EXPLOIT"
        target = tool_args.get("url", "")

    elif name_lower == "idor_checker":
        category = "HTTP"
        operation = "IDOR"
        target = tool_args.get("url", "")

    elif name_lower in ("info_gather_v2", "info_gather"):
        category = "HTTP"
        operation = "RECON"
        target = tool_args.get("target", "")

    elif name_lower in ("osint_collector", "osint"):
        category = "HTTP"
        operation = "OSINT"
        target = tool_args.get("target", "")

    elif name_lower in ("asset_scan", "asset_scanner"):
        category = "SCAN"
        operation = "ASSET"
        target = tool_args.get("target", "")

    elif name_lower in ("login_skill", "login"):
        category = "HTTP"
        operation = "LOGIN"
        target = tool_args.get("url", "")

    elif name_lower == "authenticated_request":
        category = "HTTP"
        operation = "AUTH_REQ"
        target = tool_args.get("url", "")

    elif name_lower == "ws_test":
        category = "WS"
        operation = "WEBSOCKET"
        target = tool_args.get("ws_url", "")

    # ── 文件操作类 ──
    elif name_lower in ("read_file", "readfile"):
        category = "FILE"
        operation = "READ"
        target = tool_args.get("file_path", "")

    elif name_lower in ("write_file", "writefile"):
        category = "FILE"
        operation = "WRITE"
        target = tool_args.get("file_path", "")

    elif name_lower in ("append_file", "appendfile"):
        category = "FILE"
        operation = "APPEND"
        target = tool_args.get("file_path", "")

    elif name_lower in ("list_directory", "listdir", "list_dir"):
        category = "FILE"
        operation = "LIST"
        target = tool_args.get("dir_path", "")

    elif name_lower in ("delete_file", "deletefile"):
        category = "FILE"
        operation = "DELETE"
        target = tool_args.get("path", "")

    # ── 命令执行 ──
    elif name_lower in ("run_command", "cmd", "command"):
        category = "CMD"
        operation = "RUN"
        cmd = tool_args.get("command", "")
        target = cmd[:80] + ("..." if len(cmd) > 80 else "")

    # ── 回退：从参数中嗅探 url / file_path / target 等常见字段 ──
    else:
        if "url" in tool_args:
            category = "HTTP"
            operation = "REQUEST"
            target = tool_args["url"]
        elif "file_path" in tool_args:
            category = "FILE"
            operation = "ACCESS"
            target = tool_args["file_path"]
        elif "target" in tool_args:
            category = "HTTP"
            operation = "REQUEST"
            target = tool_args["target"]
        else:
            target = json.dumps(tool_args, ensure_ascii=False)[:120]

    return category, target, operation



from framework.memory import MemoryCompressor
from skills.skill_manager import SkillManager
from config import AppConfig


class Agent:
    """
    AI Agent 核心类
    管理对话循环、工具调用、技能执行和记忆管理
    """

    def __init__(
        self,
        config: AppConfig,
        client: Optional[AsyncOpenAI] = None,
        skill_manager: Optional[SkillManager] = None,
        conversation_manager: Optional[ConversationManager] = None,
    ):
        self.config = config

        # OpenAI 客户端（默认校验 TLS；自签名内网端点可通过 openai.verify_ssl=false 关闭）
        import httpx
        _verify_ssl = getattr(config.openai, "verify_ssl", True)
        if not _verify_ssl:
            logger.warning("已关闭 API 端点的 TLS 证书校验（openai.verify_ssl=false），仅建议用于自签名内网端点")
        http_client = httpx.AsyncClient(verify=_verify_ssl)
        self.client = client or AsyncOpenAI(
            api_key=config.openai.api_key,
            base_url=config.openai.base_url,
            timeout=config.agent.request_timeout,
            http_client=http_client,
        )

        # 技能管理器
        self.skill_manager = skill_manager or SkillManager()

        # 对话管理器
        self.conversation_manager = conversation_manager or ConversationManager(
            save_dir=config.conversation.save_dir
        )

        # 记忆压缩器
        self.memory_compressor = MemoryCompressor.from_config(
            self.client, config
        ) if config.memory.enabled else None

        # 当前会话
        self.current_session_id: Optional[str] = None
        self._session_lock = threading.Lock()  # 保护 current_session_id 的线程安全

        # 钩子函数
        self._on_message_hooks: List[Callable] = []
        self._on_tool_call_hooks: List[Callable] = []
        self._on_tool_result_hooks: List[Callable] = []
        self._on_error_hooks: List[Callable] = []

        # 工具定义缓存（避免每次 API 调用重新构建）
        self._cached_tool_defs: Optional[List[Dict]] = None
        self._tool_defs_dirty: bool = True

        # Token 用量统计
        self.usage_stats: Dict[str, int] = {
            "total_prompt_tokens": 0,
            "total_completion_tokens": 0,
            "total_tokens": 0,
            "total_requests": 0,
        }

    # ----------------------------------------------------------------
    # 会话管理
    # ----------------------------------------------------------------

    def _build_system_prompt(self, session_id: str = "") -> str:
        """
        构建增强版 system prompt：
        基础指令 + workspace 路径 + 当前所有可用技能清单
        """
        base = self.config.agent.system_prompt
        manifest = self.skill_manager.get_skill_manifest()
        sid = session_id or self.current_session_id
        ws_note = (
            f"\n\n## 工作目录\n"
            f"你的工作目录是 workspace/{sid}/，"
            f"除非用户明确指定其他路径，所有执行任务产生的文件都应该在工作目录中创建和操作。"
            f"工作目录中已自动包含必要的字典文件和技能说明。"
        ) if sid else ""
        return f"{base}{ws_note}\n\n{manifest}"

    def start_session(self, session_id: str = "") -> str:
        """
        启动一个新的或加载已有的对话会话
        返回 session_id
        创建新会话时自动注入技能清单，让 AI 清楚自身能力
        """
        with self._session_lock:
            if not session_id:
                from datetime import datetime
                session_id = datetime.now().strftime("%Y%m%d_%H%M%S")

            # 尝试加载已有对话
            conv = self.conversation_manager.load_conversation(session_id)

            if conv is None:
                # 创建新对话 — 使用增强版 system prompt（含技能清单 + workspace 路径）
                enhanced_prompt = self._build_system_prompt(session_id)
                conv = self.conversation_manager.create_conversation(
                    session_id=session_id,
                    system_prompt=enhanced_prompt,
                )
            else:
                # 加载后清洗消息，移除孤立 tool 消息和重复摘要
                removed = conv.clean_messages()
                if removed > 0:
                    logger.info(f"清洗会话 '{session_id}': 移除了 {removed} 条无效消息")

            self.current_session_id = session_id
            logger.info(f"启动会话: {session_id} ({len(conv)} 条消息)")
            return session_id

    def get_current_conversation(self) -> Optional[Conversation]:
        """获取当前会话"""
        with self._session_lock:
            if not self.current_session_id:
                return None
            return self.conversation_manager.get_conversation(self.current_session_id)

    def get_current_session_id(self) -> Optional[str]:
        """获取当前会话ID（线程安全）"""
        with self._session_lock:
            return self.current_session_id

    def save_current_conversation(self) -> Optional[str]:
        """保存当前会话"""
        sid = self.get_current_session_id()
        if not sid:
            return None
        path = self.conversation_manager.save_conversation(sid)
        if path:
            logger.info(f"对话已保存: {path}")
        return path

    def switch_session(self, session_id: str) -> bool:
        """切换到指定会话"""
        with self._session_lock:
            conv = self.conversation_manager.load_conversation(session_id)
            if conv:
                self.current_session_id = session_id
                return True
            return False

    # ----------------------------------------------------------------
    # 钩子
    # ----------------------------------------------------------------

    def on_message(self, hook: Callable) -> Callable:
        """添加消息钩子，每次收到/发送消息时调用"""
        self._on_message_hooks.append(hook)
        return hook

    def on_tool_call(self, hook: Callable) -> Callable:
        """添加工具调用钩子（工具执行前触发）"""
        self._on_tool_call_hooks.append(hook)
        return hook

    def on_tool_result(self, hook: Callable) -> Callable:
        """添加工具结果钩子（工具执行后触发）"""
        self._on_tool_result_hooks.append(hook)
        return hook

    def on_error(self, hook: Callable) -> Callable:
        """添加错误钩子"""
        self._on_error_hooks.append(hook)
        return hook

    async def _run_hooks(self, hook_list: List[Callable], **kwargs) -> None:
        """运行所有钩子函数"""
        for hook in hook_list:
            try:
                result = hook(**kwargs)
                if hasattr(result, "__awaitable__") or hasattr(result, "__await__"):
                    await result
            except Exception as e:
                logger.warning(f"钩子执行失败: {e}")

    # ----------------------------------------------------------------
    # 工具定义缓存
    # ----------------------------------------------------------------

    def _get_tool_definitions(self) -> List[Dict]:
        """获取缓存的工具定义列表"""
        if self._tool_defs_dirty or self._cached_tool_defs is None:
            self._cached_tool_defs = self.skill_manager.get_all_tool_definitions()
            self._tool_defs_dirty = False
        return self._cached_tool_defs

    def invalidate_tool_cache(self) -> None:
        """标记工具定义缓存为脏（技能变更后调用）"""
        self._tool_defs_dirty = True

    def get_usage_summary(self) -> str:
        """获取 Token 用量摘要"""
        s = self.usage_stats
        return (
            f"📊 Token 用量: 总请求 {s['total_requests']} 次 | "
            f"Prompt {s['total_prompt_tokens']} | "
            f"Completion {s['total_completion_tokens']} | "
            f"合计 {s['total_tokens']}"
        )

    def _record_usage(self, response: Any) -> None:
        """记录 API 响应的 Token 用量"""
        try:
            usage = response.usage
            if usage:
                self.usage_stats["total_prompt_tokens"] += usage.prompt_tokens or 0
                self.usage_stats["total_completion_tokens"] += usage.completion_tokens or 0
                self.usage_stats["total_tokens"] += usage.total_tokens or 0
                self.usage_stats["total_requests"] += 1
        except Exception:
            pass

    # ----------------------------------------------------------------
    # API 重试
    # ----------------------------------------------------------------

    async def _call_api_with_retry(self, **api_kwargs) -> Any:
        """带指数退避重试的 API 调用"""
        import asyncio as _asyncio
        max_retries = self.config.agent.max_retries
        base_delay = 1.0
        last_error = None
        for attempt in range(max_retries + 1):
            try:
                return await self.client.chat.completions.create(**api_kwargs)
            except Exception as e:
                last_error = e
                if attempt < max_retries:
                    delay = base_delay * (2 ** attempt)
                    logger.warning(
                        f"API 调用失败 (尝试 {attempt + 1}/{max_retries + 1}): "
                        f"{type(e).__name__}: {e}，{delay:.1f}s 后重试..."
                    )
                    await _asyncio.sleep(delay)
                else:
                    logger.error(f"API 调用最终失败: {type(e).__name__}: {e}")
        raise last_error

    async def _call_api_stream_with_retry(self, **api_kwargs):
        """带重试的流式 API 调用"""
        import asyncio as _asyncio
        max_retries = self.config.agent.max_retries
        base_delay = 1.0
        last_error = None
        for attempt in range(max_retries + 1):
            try:
                return await self.client.chat.completions.create(**api_kwargs)
            except Exception as e:
                last_error = e
                if attempt < max_retries:
                    delay = base_delay * (2 ** attempt)
                    logger.warning(
                        f"流式 API 调用失败 (尝试 {attempt + 1}/{max_retries + 1}): "
                        f"{type(e).__name__}: {e}，{delay:.1f}s 后重试..."
                    )
                    await _asyncio.sleep(delay)
                else:
                    logger.error(f"流式 API 调用最终失败: {type(e).__name__}: {e}")
        raise last_error

    # ----------------------------------------------------------------
    # 核心对话循环
    # ----------------------------------------------------------------

    async def chat(self, user_input: str) -> str:
        """
        处理用户输入并返回 AI 响应
        自动处理工具调用循环
        """
        # 捕获当前 session_id，用于后续保存（防止执行期间被其他线程修改）
        session_id_at_start = self.get_current_session_id()

        conv = self.get_current_conversation()
        if conv is None:
            # 尝试从磁盘恢复（get_current_conversation 只查内存）
            if session_id_at_start:
                conv = self.conversation_manager.load_conversation(session_id_at_start)
            if conv is None:
                logger.warning(
                    f"会话丢失！current_session_id={session_id_at_start}，"
                    f"将创建新会话。请检查是否有并发修改。"
                )
                self.start_session()
                conv = self.get_current_conversation()
                session_id_at_start = self.get_current_session_id()

        # 添加用户消息
        # 进入对话前先清洗一次无效消息
        removed = conv.clean_messages()
        if removed > 0:
            logger.info(f"对话清洗: 移除了 {removed} 条无效消息")

        conv.add_user_message(user_input)
        await self._run_hooks(self._on_message_hooks,
                              role="user", content=user_input)

        # 主对话循环
        final_response = ""
        turn_count = 0
        max_turns = 20  # 防止无限循环
        # 重复失败检测
        _last_failures: List[tuple] = []  # [(tool_name, error_msg), ...]

        while turn_count < max_turns:
            turn_count += 1

            try:
                # 调用 OpenAI API（带重试 + 缓存工具定义）
                response = await self._call_api_with_retry(
                    model=self.config.openai.model,
                    messages=conv.get_openai_messages(
                        self.config.conversation.max_history_turns
                    ),
                    tools=self._get_tool_definitions(),
                    tool_choice="auto",
                    max_tokens=self.config.openai.max_tokens,
                    temperature=self.config.openai.temperature,
                    top_p=self.config.openai.top_p,
                )
            except Exception as e:
                error_msg = f"API 调用失败: {type(e).__name__}: {e}"
                logger.error(error_msg)
                await self._run_hooks(self._on_error_hooks, error=error_msg)
                return error_msg

            # 记录 Token 用量
            self._record_usage(response)

            choice = response.choices[0]
            assistant_message = choice.message

            # 记录助手消息（保留 reasoning_content 用于 DeepSeek 等模型）
            msg_data = {"role": "assistant", "content": assistant_message.content or ""}
            # DeepSeek 等模型的思考链内容，必须原样传回
            reasoning = getattr(assistant_message, "reasoning_content", None)
            if reasoning:
                msg_data["reasoning_content"] = reasoning

            if assistant_message.tool_calls:
                msg_data["tool_calls"] = []
                for tc in assistant_message.tool_calls:
                    raw_args = tc.function.arguments
                    # 校验 arguments 是否为合法 JSON，若非则尝试修复
                    fixed_args = raw_args
                    try:
                        json.loads(raw_args)
                    except (json.JSONDecodeError, TypeError):
                        parsed, err = _robust_json_parse(raw_args)
                        if parsed and not err:
                            fixed_args = json.dumps(parsed, ensure_ascii=False)
                            logger.info(
                                f"修复 tool_call arguments [{tc.function.name}]: "
                                f"原始({len(raw_args)}字符) -> 修复后({len(fixed_args)}字符)"
                            )
                        else:
                            # 解析全失败：用空对象替换，防止破损 JSON 污染后续请求
                            fixed_args = "{}"
                            logger.warning(
                                f"tool_call arguments [{tc.function.name}] 损坏，已替换为 {{}}: "
                                f"{err or '解析失败'}，原始({len(raw_args)}字符)"
                            )
                    msg_data["tool_calls"].append({
                        "id": tc.id,
                        "type": tc.type,
                        "function": {
                            "name": tc.function.name,
                            "arguments": fixed_args
                        }
                    })

            assistant_msg = Message.from_openai(msg_data)
            conv.add_message(assistant_msg)
            await self._run_hooks(self._on_message_hooks,
                                  role="assistant", content=assistant_message.content or "",
                                  tool_calls=assistant_message.tool_calls)

            # 处理文本响应
            if assistant_message.content:
                final_response = assistant_message.content

            # 处理工具调用
            if not assistant_message.tool_calls:
                break  # 没有工具调用，结束循环

            # 执行每个工具调用
            for tool_call in assistant_message.tool_calls:
                tool_name = tool_call.function.name
                tool_args_str = tool_call.function.arguments

                await self._run_hooks(
                    self._on_tool_call_hooks,
                    tool_name=tool_name,
                    tool_args=tool_args_str,
                    tool_call_id=tool_call.id,
                )

                # 解析参数（使用健壮解析器，处理 AI 生成的畸形 JSON）
                tool_args, parse_error = _robust_json_parse(tool_args_str)
                if parse_error:
                    logger.warning(f"参数解析失败 [{tool_name}]: {parse_error[:100]}")

                # 预检查：空参数时直接返回提示，避免模型空转
                if not tool_args:
                    # 获取该技能的 tool definition，找出必要参数名
                    skill_defs = self.skill_manager.get_all_tool_definitions()
                    required_params = []
                    for sd in skill_defs:
                        func = sd.get("function", {})
                        if func.get("name") == tool_name:
                            params = func.get("parameters", {}).get("properties", {})
                            required = func.get("parameters", {}).get("required", [])
                            required_params = [f"{k}({v.get('type','?')})" for k, v in params.items() if k in required]
                            break

                    hint = f"，需要的参数: {', '.join(required_params)}" if required_params else ""
                    err_detail = f"\n解析错误: {parse_error}" if parse_error else ""
                    result = SkillResult.fail(
                        f"调用 '{tool_name}' 参数无效{hint}{err_detail}"
                    )
                    logger.warning(f"空参数拦截 [{tool_name}]: {parse_error or '未提供参数'}")
                else:
                    # 执行技能
                    logger.info(f"调用技能: {tool_name}({tool_args})")
                    session_context.set_session_id(session_id_at_start or '')
                    result = await self.skill_manager.execute_skill(tool_name, **tool_args)

                # 添加工具结果消息（超长结果分层存储到 workspace 文件）
                result_dict = result.to_openai_tool_result()
                stored_content = self._store_tool_result(
                    result_dict["content"], tool_name, session_id_at_start or ""
                )
                conv.add_tool_message(
                    content=stored_content,
                    tool_call_id=tool_call.id,
                    name=tool_name,
                )

                # 触发工具结果钩子
                await self._run_hooks(
                    self._on_tool_result_hooks,
                    tool_name=tool_name,
                    success=result.success,
                    summary=result_dict["content"][:200],
                )

                # 结果有效性验证：检查技能执行结果是否为空
                if result.success and self._is_result_empty(result):
                    hint_msg = (
                        f"[系统提示] 工具 '{tool_name}' 执行成功但返回了空结果。\n"
                        f"请检查：\n"
                        f"1. 目标是否正确\n"
                        f"2. 网络连接是否正常\n"
                        f"3. 是否需要调整参数\n"
                        f"4. 是否需要尝试其他工具\n\n"
                        f"重要：如果所有结果都是0，应该报告为\"未发现\"或\"无结果\"，不能声称\"完成\"或\"成功\"。"
                    )
                    conv.add_user_message(hint_msg)
                    logger.warning(f"工具 {tool_name} 返回空结果，已注入提示让 AI 重新评估")

                # 重复失败检测：同一工具连续失败 3 次则注入提示让 AI 继续决策
                if not result.success:
                    _last_failures.append((tool_name, result_dict["content"][:200]))
                    if len(_last_failures) >= 3:
                        recent = _last_failures[-3:]
                        names = set(f[0] for f in recent)
                        if len(names) == 1:
                            error_summary = "\n".join(f"  [{i+1}] {f[1]}" for i, f in enumerate(recent))
                            hint_msg = (
                                f"[系统提示] 工具 '{tool_name}' 已连续失败 {len(recent)} 次。\n"
                                f"错误记录:\n{error_summary}\n\n"
                                f"请你：\n"
                                f"1. 分析失败原因\n"
                                f"2. 尝试换用其他工具或调整参数\n"
                                f"3. 如确实无法完成，向用户说明原因并建议替代方案"
                            )
                            # 以 user 角色注入提示（不影响 tool_call 序列完整性）
                            conv.add_user_message(hint_msg)
                            _last_failures.clear()
                            logger.warning(f"工具 {tool_name} 连续失败，已注入提示让 AI 继续决策")
                else:
                    _last_failures.clear()  # 成功后重置计数

            if turn_count >= max_turns:
                break  # 跳出 while 循环

        # 自动保存对话
        if self.config.conversation.auto_save:
            self.conversation_manager.save_conversation(session_id_at_start, conv)

        # 自动记忆压缩
        if self.memory_compressor and conv:
            await self.memory_compressor.check_and_compress(conv)
            if self.config.conversation.auto_save:
                self.conversation_manager.save_conversation(session_id_at_start, conv)

        return final_response

    def _is_result_empty(self, result: SkillResult) -> bool:
        """检查技能执行结果是否为空"""
        if not result or not result.success:
            return True
        
        data = result.data
        if data is None:
            return True
        
        # 如果是字符串，检查是否为空或只包含空白字符
        if isinstance(data, str):
            return len(data.strip()) == 0
        
        # 如果是字典，检查是否为空或所有值都是空的
        if isinstance(data, dict):
            if not data:
                return True
            # 检查是否有任何非空值
            for value in data.values():
                if value is not None and value != "" and value != [] and value != {}:
                    return False
            return True
        
        # 如果是列表，检查是否为空
        if isinstance(data, list):
            return len(data) == 0
        
        # 其他类型，假设不为空
        return False

    # ----------------------------------------------------------------
    # 工具结果分层存储
    # ----------------------------------------------------------------

    MAX_TOOL_RESULT_CHARS = 10000  # 工具结果直接存入对话的最大字符数

    def _store_tool_result(self, content: str, tool_name: str, session_id: str) -> str:
        """分层存储工具结果：超长结果写入 workspace 文件，返回对话中存储的内容"""
        if len(content) <= self.MAX_TOOL_RESULT_CHARS:
            return content

        ws_dir = f"workspace/{session_id}"
        os.makedirs(ws_dir, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        ref_file = f"{ws_dir}/tool_result_{tool_name}_{ts}.txt"
        with open(ref_file, "w", encoding="utf-8") as f:
            f.write(content)

        return (
            f"[工具 '{tool_name}' 返回了 {len(content)} 字符的详细结果]\n"
            f"完整结果已保存至: {ref_file}\n"
            f"摘要（前2000字符）:\n{content[:2000]}\n"
            f"...(共 {len(content)} 字符，需要完整数据请用 read_file 读取)"
        )

    # ----------------------------------------------------------------
    # 流式对话
    # ----------------------------------------------------------------

    async def chat_stream(self, user_input: str):
        """
        流式处理用户输入
        使用 async generator 逐块返回响应内容
        """
        # 捕获当前 session_id，用于后续保存（防止执行期间被其他线程修改）
        session_id_at_start = self.get_current_session_id()

        conv = self.get_current_conversation()
        if conv is None:
            # 尝试从磁盘恢复（get_current_conversation 只查内存）
            if session_id_at_start:
                conv = self.conversation_manager.load_conversation(session_id_at_start)
            if conv is None:
                logger.warning(
                    f"会话丢失！current_session_id={session_id_at_start}，"
                    f"将创建新会话。请检查是否有并发修改。"
                )
                self.start_session()
                conv = self.get_current_conversation()
                session_id_at_start = self.get_current_session_id()

        conv.add_user_message(user_input)

        turn_count = 0
        max_turns = 20

        # 跨轮次重复失败检测（与非流式版本保持一致）
        _stream_failures: List[tuple] = []

        while turn_count < max_turns:
            turn_count += 1
            stream = None

            try:
                stream = await self._call_api_stream_with_retry(
                    model=self.config.openai.model,
                    messages=conv.get_openai_messages(
                        self.config.conversation.max_history_turns,
                        max_chars=60000
                    ),
                    tools=self._get_tool_definitions(),
                    tool_choice="auto",
                    max_tokens=self.config.openai.max_tokens,
                    temperature=self.config.openai.temperature,
                    stream=True,
                    stream_options={"include_usage": True},
                )
            except Exception as e:
                error_msg = f"API 调用失败: {type(e).__name__}: {e}"
                logger.error(error_msg)
                yield {"type": "error", "content": error_msg}
                return

            collected_content = ""
            collected_reasoning = ""
            tool_calls_data = {}
            finish_reason = None

            try:
                async for chunk in stream:
                    delta = chunk.choices[0].delta if chunk.choices else None
                    if delta is None:
                        continue

                    # 处理文本增量
                    if delta.content:
                        collected_content += delta.content
                        yield {"type": "content", "content": delta.content}

                    # 收集 DeepSeek 思考链内容
                    reasoning = getattr(delta, "reasoning_content", None)
                    if reasoning:
                        collected_reasoning += reasoning

                    # 处理工具调用增量（流式工具调用）
                    if delta.tool_calls:
                        for tc_delta in delta.tool_calls:
                            idx = tc_delta.index
                            if idx not in tool_calls_data:
                                tool_calls_data[idx] = {
                                    "id": "",
                                    "type": "function",
                                    "function": {"name": "", "arguments": ""}
                                }
                            if tc_delta.id:
                                tool_calls_data[idx]["id"] = tc_delta.id
                            if tc_delta.function:
                                if tc_delta.function.name:
                                    tool_calls_data[idx]["function"]["name"] += tc_delta.function.name
                                if tc_delta.function.arguments:
                                    tool_calls_data[idx]["function"]["arguments"] += tc_delta.function.arguments

                    if chunk.choices and chunk.choices[0].finish_reason:
                        finish_reason = chunk.choices[0].finish_reason

            finally:
                # 确保 stream 被正确关闭，避免 RuntimeWarning
                if stream is not None:
                    # 1. 关闭内部 async iterator（__stream__ 生成器）
                    try:
                        if hasattr(stream, '_iterator'):
                            await stream._iterator.aclose()
                    except BaseException:
                        pass
                    # 2. 关闭 HTTP response
                    try:
                        if hasattr(stream, 'response') and stream.response:
                            await stream.response.aclose()
                    except BaseException:
                        pass
                    # 3. 调用 stream.close() 兜底
                    try:
                        result = stream.close()
                        if hasattr(result, '__await__'):
                            await result
                    except BaseException:
                        pass

            # 记录助手消息
            tool_calls_list = list(tool_calls_data.values()) if tool_calls_data else None
            msg_data = {
                "role": "assistant",
                "content": collected_content,
            }
            if collected_reasoning:
                msg_data["reasoning_content"] = collected_reasoning
            if tool_calls_list:
                # 校验并修复每个 tool_call 的 arguments
                for tc_entry in tool_calls_list:
                    raw_args = tc_entry["function"]["arguments"]
                    try:
                        json.loads(raw_args)
                    except (json.JSONDecodeError, TypeError):
                        parsed, err = _robust_json_parse(raw_args)
                        if parsed and not err:
                            tc_entry["function"]["arguments"] = json.dumps(parsed, ensure_ascii=False)
                        else:
                            # 解析全失败：用空对象替换，防止破损 JSON 污染后续请求
                            tc_entry["function"]["arguments"] = "{}"
                            logger.warning(
                                f"tool_call arguments [{tc_entry['function']['name']}] 损坏，"
                                f"已替换为 {{}}: {err or '解析失败'}"
                            )
                msg_data["tool_calls"] = tool_calls_list

            assistant_msg = Message.from_openai(msg_data)
            conv.add_message(assistant_msg)

            # 执行工具调用
            if tool_calls_list:
                for tc in tool_calls_list:
                    tool_name = tc["function"]["name"]
                    tool_args_str = tc["function"]["arguments"]

                    tool_args, parse_error = _robust_json_parse(tool_args_str)
                    if parse_error:
                        logger.warning(f"参数解析失败 [stream/{tool_name}]: {parse_error[:100]}")

                    # 防护：确保 tool_args 是 dict，避免 **None 崩溃
                    if not isinstance(tool_args, dict):
                        tool_args = {}

                    yield {"type": "tool_start", "tool_name": tool_name, "args": tool_args}
                    # ── filenet 请求记录 ──
                    filenet_cat, filenet_target, filenet_op = _summarize_tool_for_filenet(tool_name, tool_args)
                    yield {
                        "type": "filenet_entry",
                        "event": "request",
                        "tool_name": tool_name,
                        "category": filenet_cat,
                        "target": filenet_target,
                        "operation": filenet_op,
                        "summary": f"[{filenet_cat}] {filenet_op} {filenet_target}" if filenet_target else f"[{filenet_cat}] {filenet_op}",
                    }

                    session_context.set_session_id(session_id_at_start or '')
                    result = await self.skill_manager.execute_skill(tool_name, **tool_args)
                    result_dict = result.to_openai_tool_result()

                    # 触发工具结果钩子
                    await self._run_hooks(
                        self._on_tool_result_hooks,
                        tool_name=tool_name,
                        success=result.success,
                        summary=result_dict["content"][:200],
                    )

                    # 超长结果分层存储到 workspace 文件
                    stored_content = self._store_tool_result(
                        result_dict["content"], tool_name, session_id_at_start or ""
                    )
                    conv.add_tool_message(
                        content=stored_content,
                        tool_call_id=tc["id"],
                        name=tool_name,
                    )

                    # ── filenet 响应记录 ──
                    yield {
                        "type": "filenet_entry",
                        "event": "response",
                        "tool_name": tool_name,
                        "category": filenet_cat,
                        "target": filenet_target,
                        "operation": filenet_op,
                        "status": "success" if result.success else "failed",
                        "summary": f"[{filenet_cat}] {filenet_op} -> {'OK' if result.success else 'FAIL'}: {result_dict['content'][:100]}",
                    }
                    yield {
                        "type": "tool_result",
                        "tool_name": tool_name,
                        "content": result_dict["content"][:500],
                        "success": result.success,
                    }

                    # 结果有效性验证：检查技能执行结果是否为空
                    if result.success and self._is_result_empty(result):
                        hint_msg = (
                            f"[系统提示] 工具 '{tool_name}' 执行成功但返回了空结果。\n"
                            f"请检查：\n"
                            f"1. 目标是否正确\n"
                            f"2. 网络连接是否正常\n"
                            f"3. 是否需要调整参数\n"
                            f"4. 是否需要尝试其他工具\n\n"
                            f"重要：如果所有结果都是0，应该报告为\"未发现\"或\"无结果\"，不能声称\"完成\"或\"成功\"。"
                        )
                        conv.add_user_message(hint_msg)
                        yield {"type": "system_hint", "content": hint_msg}
                        logger.warning(f"工具 {tool_name} 返回空结果，已注入提示让 AI 重新评估")

                    # 重复失败检测（与非流式版本一致，注入提示而非中断）
                    if not result.success:
                        _stream_failures.append((tool_name, result_dict["content"][:200]))
                        if len(_stream_failures) >= 3:
                            recent = _stream_failures[-3:]
                            names = set(f[0] for f in recent)
                            if len(names) == 1:
                                error_summary = "\n".join(f"  [{i+1}] {f[1]}" for i, f in enumerate(recent))
                                hint_msg = (
                                    f"[系统提示] 工具 '{tool_name}' 已连续失败 {len(recent)} 次。\n"
                                    f"错误记录:\n{error_summary}\n\n"
                                    f"请你：\n"
                                    f"1. 分析失败原因\n"
                                    f"2. 尝试换用其他工具或调整参数\n"
                                    f"3. 如确实无法完成，向用户说明原因并建议替代方案"
                                )
                                conv.add_user_message(hint_msg)
                                _stream_failures.clear()
                                yield {"type": "system_hint", "content": hint_msg}
                                logger.warning(f"工具 {tool_name} 连续失败，已注入提示让 AI 继续决策")
                    else:
                        _stream_failures.clear()
            else:
                break  # 没有工具调用，结束循环

        # 保存和压缩 —— 直接传入 conv 引用，不从 dict 重新获取
        # 使用 session_id_at_start 保存，防止执行期间 current_session_id 被其他线程修改
        if self.config.conversation.auto_save:
            self.conversation_manager.save_conversation(session_id_at_start, conv)
        if self.memory_compressor and conv:
            await self.memory_compressor.check_and_compress(conv)
            if self.config.conversation.auto_save:
                self.conversation_manager.save_conversation(session_id_at_start, conv)

        # 发送流结束信号（确保 server 和前端知晓流已完成）
        yield {"type": "done", "content": ""}

    # ----------------------------------------------------------------
    # 重置
    # ----------------------------------------------------------------

    def reset_session(self) -> None:
        """重置当前会话（清除所有消息，重建 system prompt）"""
        with self._session_lock:
            if self.current_session_id:
                conv = self.conversation_manager.get_conversation(self.current_session_id)
                if conv:
                    # 清除所有消息并重新添加 system prompt
                    conv.messages.clear()
                    conv.summary = None
                    if self.config.agent.system_prompt:
                        from framework.conversation import Message
                        conv.add_message(Message(role="system", content=self.config.agent.system_prompt))
                    logger.info(f"重置会话: {self.current_session_id}")
                else:
                    # 会话不存在，创建新会话
                    self.conversation_manager.create_conversation(
                        self.current_session_id,
                        self.config.agent.system_prompt,
                    )

    def clear_all_sessions(self) -> int:
        """清除所有内存中的会话（不影响已保存的文件）"""
        with self._session_lock:
            count = len(self.conversation_manager.conversations)
            self.conversation_manager.conversations.clear()
            self.current_session_id = None
            return count

    # ----------------------------------------------------------------
    # 配置查看
    # ----------------------------------------------------------------

    def get_status(self) -> Dict[str, Any]:
        """获取 Agent 当前状态"""
        conv = self.get_current_conversation()
        return {
            "session_id": self.get_current_session_id(),
            "model": self.config.openai.model,
            "base_url": self.config.openai.base_url,
            "message_count": len(conv) if conv else 0,
            "estimated_tokens": conv.estimated_token_count() if conv else 0,
            "skills_count": len(self.skill_manager.get_all_skills()),
            "skills": self.skill_manager.get_skill_names(),
            "memory_compression": self.config.memory.enabled,
            "auto_save": self.config.conversation.auto_save,
            "usage": self.get_usage_summary(),
        }
