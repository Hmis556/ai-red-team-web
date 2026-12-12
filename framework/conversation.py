"""
对话管理模块 - 处理对话历史的保存、加载和管理
"""
import json
import logging
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class Message:
    """单条消息的数据结构"""
    role: str           # system / user / assistant / tool
    content: str        # 消息内容
    tool_call_id: Optional[str] = None
    tool_calls: Optional[List[Dict]] = None
    name: Optional[str] = None
    reasoning_content: Optional[str] = None   # DeepSeek 思考链内容
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())

    def to_dict(self) -> dict:
        d = {
            "role": self.role,
            "content": self.content,
            "timestamp": self.timestamp,
        }
        if self.tool_call_id:
            d["tool_call_id"] = self.tool_call_id
        if self.tool_calls:
            d["tool_calls"] = self.tool_calls
        if self.name:
            d["name"] = self.name
        if self.reasoning_content:
            d["reasoning_content"] = self.reasoning_content
        return d

    def to_openai_format(self) -> dict:
        """转换为 OpenAI API 消息格式"""
        d = {
            "role": self.role,
            "content": self.content,
        }
        if self.tool_call_id:
            d["tool_call_id"] = self.tool_call_id
        if self.tool_calls:
            d["tool_calls"] = self.tool_calls
        if self.name:
            d["name"] = self.name
        # DeepSeek 要求 assistant 消息必须原样传回 reasoning_content
        if self.role == "assistant" and self.reasoning_content:
            d["reasoning_content"] = self.reasoning_content
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "Message":
        return cls(
            role=data["role"],
            content=data.get("content", ""),
            tool_call_id=data.get("tool_call_id"),
            tool_calls=data.get("tool_calls"),
            name=data.get("name"),
            reasoning_content=data.get("reasoning_content"),
            timestamp=data.get("timestamp", datetime.now().isoformat()),
        )

    @classmethod
    def from_openai(cls, data: dict) -> "Message":
        """从 OpenAI API 返回的消息创建"""
        return cls(
            role=data["role"],
            content=data.get("content", "") or "",
            tool_call_id=data.get("tool_call_id"),
            tool_calls=data.get("tool_calls"),
            name=data.get("name"),
            reasoning_content=data.get("reasoning_content"),
        )


class Conversation:
    """单个对话会话的管理"""

    def __init__(self, session_id: str, system_prompt: str = ""):
        self.session_id = session_id
        self.messages: List[Message] = []
        self.system_prompt = system_prompt
        self.created_at = datetime.now().isoformat()
        self.updated_at = self.created_at
        self.summary: Optional[str] = None  # 记忆压缩后的摘要
        self._dirty: bool = True  # 消息是否已变更（用于跳过冗余清洗）

        if system_prompt:
            self.add_message(Message(role="system", content=system_prompt))

    def add_message(self, message: Message) -> None:
        """添加一条消息"""
        self.messages.append(message)
        self.updated_at = datetime.now().isoformat()
        self._dirty = True

    def add_user_message(self, content: str) -> None:
        """便捷方法：添加用户消息"""
        self.add_message(Message(role="user", content=content))

    def add_assistant_message(self, content: str = "",
                              tool_calls: Optional[List[Dict]] = None) -> None:
        """便捷方法：添加助手消息"""
        self.add_message(Message(
            role="assistant", content=content, tool_calls=tool_calls
        ))

    def add_tool_message(self, content: str, tool_call_id: str, name: str = "") -> None:
        """便捷方法：添加工具调用结果消息"""
        self.add_message(Message(
            role="tool", content=content,
            tool_call_id=tool_call_id, name=name
        ))

    def clean_messages(self) -> int:
        """
        清洗消息列表，移除可能导致 API 错误的无效消息：
        1. 移除孤立的 tool 消息（前面没有对应的 assistant/tool_calls）
        2. 合并重复的记忆摘要 system 消息（只保留最新的）
        3. 确保原始 system prompt 在第一条
        返回移除的消息数量
        """
        if not self.messages:
            return 0

        removed = 0
        cleaned: List[Message] = []

        # 1. 收集所有 system 消息，分离原始 prompt 和记忆摘要
        original_system = None
        memory_summaries = []
        other_systems = []

        for m in self.messages:
            if m.role == "system":
                if m.content.startswith("[记忆摘要]"):
                    memory_summaries.append(m)
                elif original_system is None:
                    original_system = m
                else:
                    other_systems.append(m)

        # 如果有原始 system prompt，先加进去
        if original_system:
            cleaned.append(original_system)

        # 只保留最新的记忆摘要
        if memory_summaries:
            cleaned.append(memory_summaries[-1])
            removed += len(memory_summaries) - 1

        # 其他 system 消息
        cleaned.extend(other_systems)

        # 1.5 移除开头的孤立tool消息（在所有assistant消息之前）
        while cleaned and cleaned[0].role == "tool":
            cleaned.pop(0)
            removed += 1
            logger.info("移除开头的孤立tool消息")

        # 2. 过滤非 system 消息，移除孤立的 tool 消息
        # 追踪当前有效的 tool_call_id 集合
        valid_tool_call_ids: set = set()

        for m in self.messages:
            if m.role == "system":
                continue  # 已处理过

            if m.role == "assistant":
                cleaned.append(m)
                # 记录本次 assistant 声明的 tool_call ID
                valid_tool_call_ids.clear()
                if m.tool_calls:
                    for tc in m.tool_calls:
                        tc_id = tc.get("id", "") if isinstance(tc, dict) else ""
                        if tc_id:
                            valid_tool_call_ids.add(tc_id)

            elif m.role == "tool":
                # 检查这个 tool 消息是否对应前面 assistant 声明的 tool_call
                if m.tool_call_id and m.tool_call_id in valid_tool_call_ids:
                    cleaned.append(m)
                else:
                    removed += 1  # 孤立 tool 消息，丢弃

            elif m.role == "user":
                cleaned.append(m)
                valid_tool_call_ids.clear()  # 用户消息清空 tool 追踪

            else:
                cleaned.append(m)

        # 3. 后处理：为没有完整 tool 消息对应的 assistant tool_calls 补充占位 tool 消息
        #    遍历 cleaned 列表，检查每个 assistant 的 tool_calls 是否都有对应的 tool 消息
        i = 0
        while i < len(cleaned):
            m = cleaned[i]
            if m.role == "assistant" and m.tool_calls:
                # 收集该 assistant 声明的所有 tool_call_id
                declared_ids = set()
                for tc in m.tool_calls:
                    tc_id = tc.get("id", "") if isinstance(tc, dict) else ""
                    if tc_id:
                        declared_ids.add(tc_id)

                # 向后扫描，直到遇到下一个 user 或 assistant，收集已响应的 tool_call_id
                responded_ids = set()
                j = i + 1
                while j < len(cleaned):
                    nm = cleaned[j]
                    if nm.role == "tool" and nm.tool_call_id:
                        responded_ids.add(nm.tool_call_id)
                    elif nm.role in ("user", "assistant"):
                        break  # 新的对话轮次开始
                    j += 1

                # 如果有声明的 tool_call_id 没有收到响应，补充占位 tool 消息
                missing = declared_ids - responded_ids
                if missing:
                    logger.info(
                        f"补充缺失的 tool 响应（{len(missing)} 个: {missing}）"
                    )
                    # 为每个缺失的 tool_call_id 添加占位 tool 消息
                    insert_pos = i + 1
                    for tc_id in missing:
                        # 提取 tool 名称（从 tool_calls 中查找）
                        tool_name = ""
                        for tc in m.tool_calls:
                            if isinstance(tc, dict) and tc.get("id") == tc_id:
                                tool_name = tc.get("function", {}).get("name", "")
                                break
                        placeholder = Message(
                            role="tool",
                            content="(工具执行结果丢失或未完成)",
                            tool_call_id=tc_id,
                            name=tool_name
                        )
                        cleaned.insert(insert_pos, placeholder)
                        insert_pos += 1
                    removed -= len(missing)  # 占位消息是新增的，不算移除
            i += 1

        self.messages = cleaned
        self._dirty = False
        return removed

    def get_openai_messages(self, max_turns: int = 0, max_chars: int = 60000) -> List[dict]:
        """
        获取适用于 OpenAI API 的消息列表
        自动清洗无效消息，确保消息序列合法
        max_turns: 限制返回的最近对话轮次，0 表示全部返回
        max_chars: 发送给 API 的总字符数上限（0=不限制），超出时裁剪最旧轮次
        注意：截断时会保证 tool_call 链条完整，不会砍掉 assistant 而保留其 tool 回复
        """
        # 每次返回前都做一次清洗（仅在消息变更后）
        if self._dirty:
            self.clean_messages()

        # ── 构建消息列表 ──
        if max_turns > 0 and len(self.messages) > max_turns:
            # 策略：从尾部安全截取，保证 tool 消息不孤立
            system_msgs = [m for m in self.messages if m.role == "system"]
            non_system_msgs = [m for m in self.messages if m.role != "system"]

            collected: List[Message] = []
            needed_tc_ids: set = set()

            for m in reversed(non_system_msgs):
                if m.role == "tool":
                    if m.tool_call_id:
                        needed_tc_ids.add(m.tool_call_id)
                    collected.append(m)
                elif m.role == "assistant":
                    collected.append(m)
                    if m.tool_calls:
                        for tc in m.tool_calls:
                            tc_id = tc.get("id", "") if isinstance(tc, dict) else ""
                            needed_tc_ids.discard(tc_id)
                elif m.role == "user":
                    collected.append(m)
                    needed_tc_ids.clear()
                else:
                    collected.append(m)

                if len(collected) >= max_turns and not needed_tc_ids:
                    break

            if needed_tc_ids:
                cleaned_collected: List[Message] = []
                active_ids: set = set()
                for m in reversed(collected):
                    if m.role == "assistant":
                        cleaned_collected.append(m)
                        active_ids.clear()
                        if m.tool_calls:
                            for tc in m.tool_calls:
                                tid = tc.get("id", "") if isinstance(tc, dict) else ""
                                if tid:
                                    active_ids.add(tid)
                    elif m.role == "tool":
                        if m.tool_call_id and m.tool_call_id in active_ids:
                            cleaned_collected.append(m)
                    elif m.role == "user":
                        cleaned_collected.append(m)
                        active_ids.clear()
                    else:
                        cleaned_collected.append(m)
                collected = list(reversed(cleaned_collected))

            collected.reverse()

            result: List[Message] = []
            seen_systems = set()
            for m in system_msgs:
                key = m.content[:50]
                if key not in seen_systems:
                    result.append(m)
                    seen_systems.add(key)
            result.extend(collected)
            messages = result
        else:
            messages = list(self.messages)

        # ── 总大小预算裁剪（按轮次从旧到新删除，保护 tool_call 链）──
        if max_chars > 0:
            messages = self._trim_by_chars(messages, max_chars)

        # ── 最终验证：移除孤立的 tool 消息 ──
        validated = []
        for m in messages:
            if m.role == "tool":
                # 检查是否有对应的assistant消息
                has_valid_assistant = False
                for prev in validated:
                    if prev.role == "assistant" and prev.tool_calls:
                        for tc in prev.tool_calls:
                            tc_id = tc.get("id", "") if isinstance(tc, dict) else ""
                            if tc_id == m.tool_call_id:
                                has_valid_assistant = True
                                break
                    if has_valid_assistant:
                        break
                if not has_valid_assistant:
                    logger.warning(f"移除孤立的tool消息: {m.tool_call_id}")
                    continue
            validated.append(m)
        messages = validated

        # ── 安全兜底：确保至少有一条 user 消息 ──
        if not any(m.role == "user" for m in messages):
            logger.warning("裁剪后丢失所有 user 消息，回退保留最后一轮对话")
            original = list(self.messages)
            for i in range(len(original) - 1, -1, -1):
                if original[i].role == "user":
                    fallback = original[i:]
                    logger.info(f"回退保留: 从第 {i} 条消息开始的 {len(fallback)} 条消息")
                    return [m.to_openai_format() for m in fallback]
            # 极端情况：连 user 消息都没有，返回 system + 最后一条 assistant
            if original:
                return [m.to_openai_format() for m in original[-2:]]

        return [m.to_openai_format() for m in messages]

    def _trim_by_chars(self, messages: List["Message"], max_chars: int) -> List["Message"]:
        """按字符数预算裁剪消息列表，从最旧消息开始截断，保留最后一条 user 消息"""
        total = sum(len(m.content or "") for m in messages)
        if total <= max_chars:
            return messages

        systems = [m for m in messages if m.role == "system"]
        others = [m for m in messages if m.role != "system"]

        if not others:
            return messages

        # 找到最后一条 user 消息的位置（永远保留，不被删除）
        last_user_idx = -1
        for i in range(len(others) - 1, -1, -1):
            if others[i].role == "user":
                last_user_idx = i
                break

        trimmed = list(others)
        target = total - max_chars
        removed_total = 0

        # 阶段1：从最旧的消息开始逐条截断（保留前2000字符 + 截断提示）
        # 不处理最后一条 user 消息及其后续消息
        protect_from = last_user_idx if last_user_idx > 0 else len(trimmed)
        for i in range(protect_from):
            if removed_total >= target:
                break
            msg_content = trimmed[i].content or ""
            msg_len = len(msg_content)
            if msg_len > 2000:
                trimmed[i] = Message(
                    role=trimmed[i].role,
                    content=msg_content[:2000] + f"\n...[截断，原长度 {msg_len} 字符]",
                    tool_call_id=trimmed[i].tool_call_id,
                    tool_calls=trimmed[i].tool_calls,
                    name=trimmed[i].name,
                    reasoning_content=trimmed[i].reasoning_content,
                    timestamp=trimmed[i].timestamp,
                )
                removed_total += msg_len - 2000

        # 阶段2：如果截断后还不够，从最旧开始整条删除（但保留最后 user 消息）
        if removed_total < target:
            i = 0
            while i < len(trimmed) and removed_total < target:
                if i == last_user_idx:
                    i += 1
                    continue
                msg_len = len(trimmed[i].content or "")
                removed_total += msg_len
                trimmed.pop(i)
                if last_user_idx > i:
                    last_user_idx -= 1

        result = systems + trimmed
        logger.info(
            f"总大小预算裁剪: {total} → {sum(len(m.content or '') for m in result)} 字符 "
            f"(限制 {max_chars})，保留 {len(trimmed)}/{len(others)} 条非系统消息，"
            f"最后user消息{'已保留' if any(m.role == 'user' for m in trimmed) else '缺失'}"
        )
        return result

    def get_recent_messages(self, count: int) -> List[Message]:
        """获取最近的 N 条消息"""
        return self.messages[-count:] if count > 0 else self.messages

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "system_prompt": self.system_prompt,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "summary": self.summary,
            "messages": [m.to_dict() for m in self.messages],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Conversation":
        conv = cls(
            session_id=data["session_id"],
            system_prompt=data.get("system_prompt", ""),
        )
        conv.created_at = data.get("created_at", conv.created_at)
        conv.updated_at = data.get("updated_at", conv.updated_at)
        conv.summary = data.get("summary")
        conv.messages = [Message.from_dict(m) for m in data.get("messages", [])]
        return conv

    def estimated_token_count(self) -> int:
        total = 0
        for m in self.messages:
            if m.content:
                total += len(m.content) // 3 + 1
            if m.role == "assistant" and m.reasoning_content:
                total += len(m.reasoning_content) // 3 + 1
        return total

    def __len__(self) -> int:
        return len(self.messages)

    def __str__(self) -> str:
        return f"Conversation({self.session_id}, {len(self.messages)} msgs)"


class ConversationManager:
    """对话管理器 - 管理多个对话会话（含 LRU 淘汰）"""

    def __init__(self, save_dir: str = "history", max_cached: int = 50):
        self.save_dir = Path(save_dir)
        self.save_dir.mkdir(parents=True, exist_ok=True)
        self.conversations: Dict[str, Conversation] = {}
        self._access_order: List[str] = []  # LRU 访问顺序，最近访问在末尾
        self.max_cached = max_cached
        self._lock = threading.RLock()  # 保护 conversations / _access_order 的线程安全

    def _touch(self, session_id: str) -> None:
        """记录会话访问（LRU 追踪）—— 需在 _lock 内调用"""
        if session_id in self._access_order:
            self._access_order.remove(session_id)
        self._access_order.append(session_id)

    def _evict_lru(self) -> None:
        """淘汰最久未使用的会话（超过上限时）—— 需在 _lock 内调用"""
        while len(self.conversations) > self.max_cached and self._access_order:
            oldest = self._access_order.pop(0)
            if oldest in self.conversations:
                # 淘汰前自动保存
                self._save_conversation_unlocked(oldest)
                del self.conversations[oldest]
                logger.debug(f"LRU 淘汰会话: {oldest}")

    def _save_conversation_unlocked(self, session_id: str) -> Optional[str]:
        """内部保存（不加锁，调用者需持有 _lock），原子写入"""
        conv = self.conversations.get(session_id)
        if conv is None:
            return None
        file_path = self.save_dir / f"{session_id}.json"
        tmp_path = self.save_dir / f"{session_id}.tmp"
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(conv.to_dict(), f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, file_path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink()
            raise
        return str(file_path)

    def create_conversation(self, session_id: str = "",
                            system_prompt: str = "") -> Conversation:
        """创建新的对话会话"""
        with self._lock:
            if not session_id:
                session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
            conv = Conversation(session_id, system_prompt)
            self.conversations[session_id] = conv
            self._touch(session_id)
            self._evict_lru()
            return conv

    def get_conversation(self, session_id: str) -> Optional[Conversation]:
        """获取指定会话"""
        with self._lock:
            conv = self.conversations.get(session_id)
            if conv:
                self._touch(session_id)
            return conv

    def get_or_create(self, session_id: str,
                      system_prompt: str = "") -> Conversation:
        """获取或创建会话"""
        with self._lock:
            conv = self.conversations.get(session_id)
            if conv is None:
                return self.create_conversation(session_id, system_prompt)
            self._touch(session_id)
            self._evict_lru()
            return conv

    def list_sessions(self) -> List[str]:
        """列出所有可用会话 ID（排除幽灵会话：内存中空且无磁盘文件）"""
        with self._lock:
            mem_sessions = {sid: conv for sid, conv in self.conversations.items()}
        sessions = set()
        for f in self.save_dir.glob("*.json"):
            if f.stat().st_size == 0:
                continue  # 跳过空文件
            sessions.add(f.stem)
        # 合并内存中的会话（排除空的幽灵会话，但保留刚创建仅有 system prompt 的新会话）
        for sid, conv in mem_sessions.items():
            if sid in sessions:
                continue
            if len(conv) > 0:  # 至少有一条消息（system prompt）
                sessions.add(sid)
        return sorted(sessions)

    def save_conversation(self, session_id: str, conv=None) -> Optional[str]:
        """保存对话到文件（原子写入），返回文件路径。
        可传入 conv 引用以避免从 dict 重新获取（防止多线程下引用不一致）。"""
        with self._lock:
            if conv is None:
                conv = self.conversations.get(session_id)
            if conv is None:
                return None
            self._touch(session_id)
            file_path = self.save_dir / f"{session_id}.json"
            tmp_path = self.save_dir / f"{session_id}.tmp"
            try:
                with open(tmp_path, "w", encoding="utf-8") as f:
                    json.dump(conv.to_dict(), f, indent=2, ensure_ascii=False)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, file_path)  # 原子替换
            except Exception:
                if tmp_path.exists():
                    tmp_path.unlink()
                raise
            return str(file_path)

    def load_conversation(self, session_id: str) -> Optional[Conversation]:
        """从文件加载对话；文件不存在则尝试从内存返回（避免幽灵会话无法切换）"""
        file_path = self.save_dir / f"{session_id}.json"
        if file_path.exists():
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                conv = Conversation.from_dict(data)
                with self._lock:
                    self.conversations[session_id] = conv
                    self._touch(session_id)
                    self._evict_lru()
                return conv
            except (json.JSONDecodeError, IOError) as e:
                logger.error(f"加载对话文件失败 {session_id}: {e}，将删除损坏文件")
                try:
                    file_path.unlink()
                except OSError:
                    pass
                # 不回退到内存，损坏文件已清理
        # 文件不存在或已损坏：回退到内存中的会话
        with self._lock:
            conv = self.conversations.get(session_id)
            if conv and len(conv) > 0:
                self._touch(session_id)
                return conv
        return None

    def delete_conversation(self, session_id: str) -> bool:
        """删除对话（内存 + .json + .tmp）。内存中存在 或 文件被删除 均视为成功"""
        with self._lock:
            existed = session_id in self.conversations
            self.conversations.pop(session_id, None)
            if session_id in self._access_order:
                self._access_order.remove(session_id)
        file_deleted = False
        for ext in (".json", ".tmp"):
            fp = self.save_dir / f"{session_id}{ext}"
            if fp.exists():
                try:
                    fp.unlink()
                    file_deleted = True
                except OSError:
                    pass
        return existed or file_deleted

    def save_all(self) -> int:
        """保存所有对话，返回保存数量"""
        with self._lock:
            count = 0
            for session_id in list(self.conversations.keys()):
                if self._save_conversation_unlocked(session_id):
                    count += 1
            return count
