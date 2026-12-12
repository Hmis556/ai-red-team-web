"""
记忆压缩模块 - 对话历史过长时的摘要压缩功能
保留关键信息的同时减少 token 消耗
"""
import logging
from typing import List, Optional
from dataclasses import dataclass

from openai import AsyncOpenAI

from .conversation import Conversation, Message

logger = logging.getLogger(__name__)


@dataclass
class CompressionResult:
    """压缩结果"""
    summary: str
    original_message_count: int
    compressed_message_count: int
    preserved_turns: int
    original_token_count: int
    compressed_token_count: int


class MemoryCompressor:
    """
    记忆压缩器
    当对话总 token 数超过阈值时，将早期对话压缩为摘要
    """

    def __init__(
        self,
        client: AsyncOpenAI,
        threshold_tokens: int = 50000,
        summary_model: str = "",
        preserve_recent_turns: int = 10,
        min_compression_ratio: float = 0.7,
    ):
        """
        Args:
            client: OpenAI 异步客户端
            threshold_tokens: 触发压缩的对话总 token 数阈值
            summary_model: 用于摘要的模型（空则使用默认模型名）
            preserve_recent_turns: 压缩时保留的最近完整对话轮次
            min_compression_ratio: 摘要最大为被压缩原文的比例上限（必须 < 1.0）
        """
        self.client = client
        self.threshold_tokens = threshold_tokens
        self.summary_model = summary_model or "gpt-4o"
        self.preserve_recent_turns = preserve_recent_turns
        self.min_compression_ratio = min_compression_ratio

    @staticmethod
    def _estimate_tokens(text: str) -> int:
        """粗略估算文本的 token 数（中英文混合按 3 字符/token）"""
        return len(text) // 3 + 1

    async def check_and_compress(self, conversation: Conversation) -> Optional[CompressionResult]:
        """检查对话是否需要压缩，基于总 token 数触发"""
        if conversation.estimated_token_count() < self.threshold_tokens:
            return None
        return await self.compress(conversation)

    async def compress(self, conversation: Conversation) -> CompressionResult:
        """
        执行对话压缩：
        1. 将早期对话（除 system prompt 和最近 preserve_recent_turns 轮）生成摘要
        2. 用摘要替换被压缩的部分
        3. 验证摘要大小满足压缩比要求
        """
        # 压缩前先做一次清洗，避免压缩无效消息
        conversation.clean_messages()

        messages = conversation.messages

        # 分离 system prompt：排除旧的记忆摘要，只保留原始 system prompt
        original_systems = [
            m for m in messages if m.role == "system" and not m.content.startswith("[记忆摘要]")
        ]
        non_system_msgs = [m for m in messages if m.role != "system"]

        if not non_system_msgs:
            return CompressionResult("", len(messages), len(messages), 0, 0, 0)

        # 基于 "轮次"（user 消息）计算保留量，而非原始消息数
        # 找到最近 preserve_recent_turns 个 user 消息的位置，从该位置开始保留
        user_msg_indices = [
            i for i, m in enumerate(non_system_msgs) if m.role == "user"
        ]
        if len(user_msg_indices) >= self.preserve_recent_turns:
            # 从倒数第 preserve_recent_turns 个 user 消息开始保留
            preserve_from_idx = user_msg_indices[-self.preserve_recent_turns]
        else:
            # user 消息数量不足，保留所有非 system 消息
            preserve_from_idx = 0

        recent_msgs = non_system_msgs[preserve_from_idx:]
        old_msgs = non_system_msgs[:preserve_from_idx]

        if not old_msgs:
            return CompressionResult(
                conversation.summary or "",
                len(messages), len(messages), len(recent_msgs), 0, 0
            )

        # 计算被压缩部分的原始 token 数
        original_old_tokens = sum(
            self._estimate_tokens(m.content or "")
            for m in old_msgs
        )

        # 生成摘要（不限制 max_tokens，让模型自由生成）
        summary = await self._generate_summary(old_msgs, conversation.summary)

        # 验证摘要大小是否满足压缩比要求
        summary_tokens = self._estimate_tokens(summary)
        if summary_tokens > original_old_tokens * self.min_compression_ratio:
            logger.warning(
                f"摘要压缩比不足: {summary_tokens} / {original_old_tokens} "
                f"= {summary_tokens / original_old_tokens:.1%} > {self.min_compression_ratio:.0%}"
            )

        # 构建压缩后的消息列表：原始 system + 新摘要 + 最近消息
        compressed_messages: List[Message] = list(original_systems)

        if summary:
            compressed_messages.append(Message(
                role="system",
                content=f"[记忆摘要] 以下是之前对话的摘要:\n{summary}"
            ))

        compressed_messages.extend(recent_msgs)

        # 更新对话
        conversation.messages = compressed_messages
        conversation.summary = summary

        compressed_token_count = conversation.estimated_token_count()

        result = CompressionResult(
            summary=summary,
            original_message_count=len(messages),
            compressed_message_count=len(compressed_messages),
            preserved_turns=self.preserve_recent_turns,
            original_token_count=original_old_tokens,
            compressed_token_count=compressed_token_count,
        )

        logger.info(
            f"记忆压缩完成: {result.original_message_count} -> "
            f"{result.compressed_message_count} 条消息, "
            f"摘要 {summary_tokens} tokens / 原文 {original_old_tokens} tokens "
            f"({summary_tokens / original_old_tokens:.0%})"
        )
        return result

    async def _generate_summary(
        self, messages: List[Message],
        previous_summary: Optional[str] = None
    ) -> str:
        """调用 LLM 生成对话摘要（不限制 max_tokens）"""
        summary_prompt = (
            "请对以下对话内容进行准确的摘要总结，保留所有重要的信息、决策、用户偏好和关键细节。"
            "特别注意：1) 仅总结实际发生的内容，不要添加不存在的信息；"
            "2) 对于安全测试结果，必须准确记录技能返回的结果，不要夸大或编造漏洞；"
            "3) 区分已确认和疑似的结果。"
        )
        if previous_summary:
            summary_prompt += (
                f"\n\n这是之前的对话摘要（请在新的摘要中合并这些信息）:\n{previous_summary}"
            )

        summary_messages = [
            {"role": "system", "content": summary_prompt},
        ]

        for m in messages:
            msg_dict = m.to_openai_format()
            if m.role == "tool" and m.content and len(m.content) > 500:
                msg_dict["content"] = m.content[:500] + f"\n...(结果过长，省略 {len(m.content)-500} 字符)"
            summary_messages.append(msg_dict)

        summary_messages.append({
            "role": "user",
            "content": (
                "请用中文总结以上对话的核心内容，包括："
                "1) 用户目标和需求 2) 已完成的操作 "
                "3) 重要的配置和偏好 4) 未完成的任务。"
                "保持简洁但有信息量。"
            )
        })

        try:
            response = await self.client.chat.completions.create(
                model=self.summary_model,
                messages=summary_messages,
                temperature=0.1,
            )
            summary = response.choices[0].message.content.strip()
            return summary
        except Exception as e:
            logger.error(f"生成摘要失败: {e}")
            return previous_summary or "（摘要生成失败）"

    @classmethod
    def from_config(cls, client: AsyncOpenAI, config) -> "MemoryCompressor":
        """从配置对象创建压缩器"""
        summary_model = config.memory.summary_model or config.openai.model
        return cls(
            client=client,
            threshold_tokens=config.memory.compression_threshold_tokens,
            summary_model=summary_model,
            preserve_recent_turns=config.memory.preserve_recent_turns,
            min_compression_ratio=config.memory.min_compression_ratio,
        )
