"""
会话上下文模块 - 使用 threading.local 存储当前会话ID
解决 skill 无法获取 session_id 的问题
"""
import threading
from typing import Optional

_context = threading.local()


def set_session_id(session_id: str) -> None:
    """设置当前线程的会话ID"""
    _context.session_id = session_id


def get_session_id() -> str:
    """获取当前线程的会话ID，未设置时返回空字符串"""
    return getattr(_context, 'session_id', '')


def set_agent(agent) -> None:
    """设置当前线程的Agent引用（可选，供skill访问agent能力）"""
    _context.agent = agent


def get_agent():
    """获取当前线程的Agent引用"""
    return getattr(_context, 'agent', None)


def clear() -> None:
    """清除当前线程的所有上下文"""
    _context.__dict__.clear()
