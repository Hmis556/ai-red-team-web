"""
AI Agent Framework - 主入口（GUI 模式）
基于 OpenAI API 的智能体框架，支持技能扩展、对话管理和记忆压缩

用法:
    python main.py                          # GUI 交互模式
    python main.py -q "你的问题"            # 终端单次问答
"""
import argparse
import asyncio
import json
import logging
import logging.handlers
import sys
import threading
from pathlib import Path
from typing import Optional

_ROOT = Path(__file__).parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


def _setup_logging():
    """配置日志：控制台 + 按日期轮转的文件日志"""
    log_dir = _ROOT / "logs"
    log_dir.mkdir(exist_ok=True)

    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG)

    # 控制台输出（INFO 级别）
    console = logging.StreamHandler()
    console.setLevel(logging.INFO)
    console.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S"
    ))
    root_logger.addHandler(console)

    # 文件输出：按日期轮转，保留 7 天（DEBUG 级别）
    try:
        file_handler = logging.handlers.TimedRotatingFileHandler(
            filename=str(log_dir / "agent.log"),
            when="midnight",
            interval=1,
            backupCount=7,
            encoding="utf-8",
        )
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(logging.Formatter(
            "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
        ))
        root_logger.addHandler(file_handler)
    except Exception:
        pass  # 文件日志不可用时静默跳过

_setup_logging()

from config import load_config
from skills.skill_manager import SkillManager
from framework.conversation import ConversationManager
from framework.agent import Agent
from gui import AppGUI, TaskMonitorWindow


# ============================================================
# 工具函数：修复对话消息顺序
# ============================================================

def fix_system_message_order(messages: list) -> list:
    """
    修复 messages 中 system 消息的位置，确保它们在列表开头。
    多条 system 消息会合并为一条，中间用两个换行分隔。
    如果列表中没有 system 消息，直接返回原列表（去除尾部可能残留的空内容）。
    """
    if not isinstance(messages, list):
        return messages

    system_contents = []
    others = []

    for msg in messages:
        if isinstance(msg, dict) and msg.get("role") == "system":
            system_contents.append(msg.get("content", ""))
        else:
            others.append(msg)

    if not system_contents:
        # 没有 system 消息，无需处理
        return others

    combined_system = {"role": "system", "content": "\n\n".join(system_contents)}
    return [combined_system] + others


# ============================================================
# 初始化
# ============================================================

def initialize_agent(config_path: Optional[str] = None) -> Agent:
    config = load_config(config_path)
    history_dir = Path(config.conversation.save_dir)
    history_dir.mkdir(parents=True, exist_ok=True)

    skill_manager = SkillManager()
    skill_manager.discover_skills()

    # 注入 SkillManager 给 ParallelTaskSkill（使其能调用其他技能）
    try:
        from skills.parallel_task_skill import ParallelTaskSkill
        ParallelTaskSkill.set_skill_manager(skill_manager)
    except ImportError:
        pass

    conversation_manager = ConversationManager(
        save_dir=config.conversation.save_dir
    )

    agent = Agent(
        config=config,
        skill_manager=skill_manager,
        conversation_manager=conversation_manager,
    )
    return agent


# ============================================================
# GUI 模式
# ============================================================

def _handle_gui_command(agent, gui, cmd: str):
    """处理 GUI 中的系统命令"""
    parts = cmd.split(maxsplit=1)
    command = parts[0].lower()
    arg = parts[1] if len(parts) > 1 else ""

    if command in ("/quit", "/exit", "/q"):
        gui.add_system_msg("再见。")
        gui.close()

    elif command == "/help":
        lines = []
        for name, desc in [
            ("/help", "显示此帮助"),
            ("/quit", "退出程序"),
            ("/new", "开始新会话"),
            ("/list", "列出所有会话"),
            ("/switch <id>", "切换到指定会话"),
            ("/save", "手动保存当前会话"),
            ("/status", "显示当前状态"),
            ("/skills", "列出所有可用技能"),
            ("/config", "显示当前配置"),
            ("/clear", "清空所有窗格"),
            ("/md", "切换 Markdown 渲染开关"),
            ("/fix <id>", "修复指定会话的消息顺序"),
        ]:
            lines.append(f"  {name:<20} {desc}")
        gui.add_system_msg("系统命令:\n" + "\n".join(lines))

    elif command == "/new":
        agent.start_session()
        gui.add_system_msg(f"新会话: {agent.current_session_id}")

    elif command == "/list":
        sessions = agent.conversation_manager.list_sessions()
        if sessions:
            s_list = "\n".join(
                f"  {s}{'  <--' if s == agent.current_session_id else ''}"
                for s in sessions
            )
            gui.add_system_msg(f"会话 ({len(sessions)}):\n{s_list}")
        else:
            gui.add_system_msg("暂无保存的会话")

    elif command == "/switch":
        if not arg:
            gui.add_system_msg("用法: /switch <session_id>")
        elif agent.switch_session(arg):
            gui.add_system_msg(f"已切换到: {arg}")
        else:
            gui.add_system_msg(f"未找到会话: {arg}")

    elif command == "/save":
        path = agent.save_current_conversation()
        if path:
            gui.add_system_msg(f"已保存: {path}")
        else:
            gui.add_system_msg("保存失败")

    elif command == "/status":
        s = agent.get_status()
        text = "\n".join(f"  {k}: {v}" for k, v in s.items())
        gui.add_system_msg(f"Agent 状态:\n{text}")

    elif command == "/skills":
        names = agent.skill_manager.get_skill_names()
        gui.add_system_msg(
            f"可用技能 ({len(names)}):\n" +
            "\n".join(f"  - {n}" for n in sorted(names))
        )

    elif command == "/config":
        import json
        gui.add_system_msg(
            "当前配置:\n" +
            json.dumps(agent.config.to_dict(), indent=2, ensure_ascii=False)
        )

    elif command == "/fix":
        if not arg:
            gui.add_system_msg("用法: /fix <session_id>")
            return

        session_id = arg.strip()
        # load_conversation 返回 Conversation 对象（同时加载到内存）
        conv = agent.conversation_manager.load_conversation(session_id)
        if conv is None:
            gui.add_system_msg(f"会话 {session_id} 为空或不存在")
            return

        # 清洗无效消息并保存
        removed = conv.clean_messages()
        path = agent.conversation_manager.save_conversation(session_id)
        gui.add_system_msg(
            f"✅ 会话 {session_id} 已修复（{len(conv)} 条消息"
            + (f"，移除 {removed} 条无效消息）" if removed > 0 else "）")
        )
        gui.add_log("INFO",
                     f"修复会话 {session_id}: {len(conv)} 条消息, 移除 {removed} 条")

    elif command == "/clear":
        gui.clear_all_panes()
        gui.add_system_msg("已清空所有窗格")

    elif command == "/md":
        gui.toggle_markdown()

    else:
        gui.add_system_msg(f"未知命令: {command}  (/help 查看可用命令)")


def run_gui(agent: Agent):
    """启动 GUI 交互模式（v2.0 优化版）"""
    gui = AppGUI(
        on_send=lambda text: None,  # 实际回调在下方设置
        on_cancel=lambda: None,
        skill_manager=agent.skill_manager,
        enable_markdown=agent.config.agent.enable_markdown,
    )

    # ── 注册钩子 ──
    async def _on_tool_call(tool_name: str, tool_args: str, **kwargs):
        try:
            args_dict = json.loads(tool_args)
        except Exception:
            args_dict = {"raw": tool_args[:200]}
        gui.add_skill_call(tool_name, args_dict)

    async def _on_tool_result(tool_name: str, success: bool, summary: str, **kwargs):
        gui.add_skill_result(tool_name, success, summary)

    async def _on_error(error: str, **kwargs):
        gui.add_log("ERROR", error[:200])

    agent.on_tool_call(_on_tool_call)
    agent.on_tool_result(_on_tool_result)
    agent.on_error(_on_error)

    # ── 并行任务监控窗口管理 ──
    _monitor_windows: dict = {}  # group_id -> TaskMonitorWindow
    _cancelled_groups: set = set()

    from skills.parallel_task_skill import event_bus

    def _create_monitor(group):
        """创建任务监控窗口（必须在主线程执行）"""
        group_id = group.id
        group_name = group.name
        total = len(group.tasks)

        def on_cancel(gid):
            _cancelled_groups.add(gid)
            group.cancelled = True
            gui.add_log("WARN", f"用户取消任务组: {group_name}")

        win = TaskMonitorWindow(
            group_name=group_name,
            group_id=group_id,
            total_tasks=total,
            on_cancel=on_cancel,
        )
        _monitor_windows[group_id] = win
        gui.add_log("INFO", f"创建监控窗口: {group_name} ({total} 个子任务)")

    def _create_monitor_safe(group):
        """线程安全：将 Toplevel 创建调度到主线程"""
        gui.root.after(0, lambda: _create_monitor(group))

    def _on_group_done(group_id, result):
        """任务组完成回调"""
        gui.add_log("INFO",
                     f"任务组完成: {result.group_name} | "
                     f"✅{result.succeeded} ❌{result.failed} ↩{result.rolled_back}")
        # 延迟关闭窗口（让用户看到最终状态，用 after 保证主线程操作）
        def _delayed_close():
            win = _monitor_windows.pop(group_id, None)
            if win:
                try:
                    win.close()
                except Exception:
                    pass
        gui.root.after(3000, _delayed_close)

    event_bus.register_listener("task_group_start", _create_monitor_safe)
    event_bus.register_listener("task_group_done", _on_group_done)

    # ── 命令处理器 ──
    def handle_command(cmd: str):
        _handle_gui_command(agent, gui, cmd)
    gui.set_command_handler(handle_command)

    # ── 发送消息回调（统一流式输出，MD/普通由 GUI 内部路由）──
    def on_user_send(text: str):
        gui.add_log("INFO", f"用户: {text[:80]}")

        def _run_async():
            try:
                import asyncio
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)

                if hasattr(agent, 'chat_stream'):
                    gui.start_stream()
                    async def _stream():
                        gen = agent.chat_stream(text)
                        try:
                            async for chunk in gen:
                                if gui.is_cancelled():
                                    break
                                if chunk.get("type") == "content":
                                    gui.add_stream_chunk(chunk["content"])
                                elif chunk.get("type") == "tool_start":
                                    gui.add_log("INFO", f"调用技能: {chunk['tool_name']}")
                                elif chunk.get("type") == "tool_result":
                                    status = "OK" if chunk.get("success") else "FAIL"
                                    gui.add_log("INFO" if chunk.get("success") else "WARN",
                                                f"技能 {chunk['tool_name']}: {status}")
                                    gui.add_skill_result(
                                        chunk["tool_name"], chunk.get("success", False),
                                        chunk.get("content", "")[:200]
                                    )
                                elif chunk.get("type") == "error":
                                    gui.add_log("ERROR", chunk["content"][:200])
                        finally:
                            # 显式关闭 async generator，避免 "Task was destroyed but it is pending!"
                            try:
                                await gen.aclose()
                            except Exception:
                                pass
                        gui.end_stream()
                    loop.run_until_complete(_stream())
                else:
                    response = loop.run_until_complete(agent.chat(text))
                    if response and not gui.is_cancelled():
                        gui.add_ai_msg(response)
                        gui.add_log("INFO", f"AI 响应: {response[:80]}...")

                loop.close()
            except Exception as e:
                gui.add_log("ERROR", f"对话异常: {e}")
                if not gui.is_cancelled():
                    gui.add_system_msg(f"❌ 错误: {e}")
            finally:
                gui.set_processing(False)

        threading.Thread(target=_run_async, daemon=True).start()

    gui.on_send = on_user_send

    # ── 启动信息 ──
    status = agent.get_status()
    gui.add_system_msg(f"模型: {status['model']}")
    gui.add_system_msg(f"技能: {status['skills_count']} 个")
    gui.add_system_msg(f"会话: {status['session_id']}")
    gui.add_log("INFO", "AI Agent v2.0 已就绪")
    gui.set_status_right(f"模型: {status['model']} | 技能: {status['skills_count']}")

    gui.run()


# ============================================================
# 备用：终端单次问答
# ============================================================

def terminal_query(agent: Agent, query: str):
    print(f"用户: {query}")
    response = asyncio.run(agent.chat(query))
    print(f"AI: {response}")


# ============================================================
# 主入口
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="AI Agent Framework"
    )
    parser.add_argument("-q", "--query", help="终端单次问答模式")
    parser.add_argument("-c", "--config", help="指定配置文件路径")
    args = parser.parse_args()

    agent = initialize_agent(args.config)
    agent.start_session()

    if args.query:
        terminal_query(agent, args.query)
    else:
        run_gui(agent)


if __name__ == "__main__":
    main()