#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Web GUI Server - 基于 Flask 的 AI Agent Web 界面
保留全部功能，需登录后才能使用相关功能
"""
from __future__ import annotations
import asyncio
import json
import logging
import os
import queue
import sys
import threading
import time
from functools import wraps
from pathlib import Path
from typing import Optional

from flask import (
    Flask, render_template, request, jsonify, session,
    redirect, url_for, Response, stream_with_context,
)

# ── 将项目根目录加入 sys.path ──
_ROOT = Path(__file__).parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

# ── 导入框架核心 ──
from main import initialize_agent
from framework.agent import Agent

# ============================================================
# Flask App 初始化
# ============================================================

# ── 日志配置 ──
logger = logging.getLogger("web_app")


def _resolve_secret_key() -> str:
    """Flask 秘钥优先级：FLASK_SECRET_KEY 环境变量 > .flask_secret 文件 > 进程内随机"""
    env_key = os.environ.get("FLASK_SECRET_KEY")
    if env_key:
        return env_key
    secret_file = _ROOT / ".flask_secret"
    try:
        if secret_file.exists():
            saved = secret_file.read_text(encoding="utf-8").strip()
            if saved:
                return saved
        import secrets
        generated = secrets.token_hex(32)
        secret_file.write_text(generated, encoding="utf-8")
        logger.info(f"已生成随机 Flask 秘钥并保存到 {secret_file}")
        return generated
    except OSError:
        import secrets
        return secrets.token_hex(32)


app = Flask(__name__)
app.secret_key = _resolve_secret_key()
app.config["SESSION_TYPE"] = "filesystem"

# ── 全局 Agent 实例 ──
_agent: Optional[Agent] = None
_agent_lock = threading.Lock()

# ── 后台任务追踪 ──
# {session_id: {"status": "pending"|"running"|"done"|"error",
#                "thread": Thread,
#                "chunks": queue.Queue(),
#                "started_at": float,
#                "error": str}}
_running_tasks: dict = {}
_tasks_lock = threading.Lock()

# ============================================================
# 演示模式：Workspace 沙箱辅助函数
# ============================================================

def _is_demo_mode() -> bool:
    """检查是否为演示模式（仅通过 config.json 控制）"""
    try:
        return get_agent().config.agent.demo_mode
    except Exception:
        return False

def _get_workspace_dir(session_id: str = None) -> Path:
    """获取会话的 workspace 目录，自动创建并复制基础文件（首次）"""
    import shutil as _shutil
    if session_id is None:
        agent = get_agent()
        session_id = agent.current_session_id or "default"
    ws = _ROOT / "workspace" / session_id
    created = not ws.exists()
    ws.mkdir(parents=True, exist_ok=True)
    # 首次创建时复制基础文件
    if created:
        base_files = get_agent().config.agent.workspace_base_files
        for rel_path in base_files:
            src = _ROOT / rel_path
            dst = ws / rel_path
            if src.exists():
                dst.parent.mkdir(parents=True, exist_ok=True)
                try:
                    if src.is_dir():
                        _shutil.copytree(src, dst)
                    else:
                        _shutil.copy2(src, dst)
                except Exception:
                    pass  # 复制失败不阻塞
    return ws

def _resolve_demo_path(path: str, session_id: str = None) -> Path:
    """
    演示模式下将路径解析到 session workspace 内。
    支持绝对路径（前端文件树点击）和相对路径。
    拒绝 .. 穿越和 workspace 外的路径。
    """
    import os as _os
    if not _is_demo_mode():
        return Path(_os.path.abspath(path))

    ws = _get_workspace_dir(session_id).resolve()
    clean = path.strip()

    # 拒绝路径穿越
    if '..' in clean.replace('\\', '/'):
        raise ValueError("演示模式下禁止路径穿越")

    # 尝试 1：绝对路径 — 直接解析并在 workspace 内验证
    try:
        candidate = Path(clean).resolve()
        ws_str = str(ws)
        cand_str = str(candidate)
        # 跨平台判断：candidate 必须以 ws 开头，且下一个字符是分隔符或结尾
        if cand_str == ws_str or cand_str.startswith(ws_str + _os.sep):
            if candidate.is_dir():
                return candidate
            candidate.parent.mkdir(parents=True, exist_ok=True)
            return candidate
    except (OSError, ValueError):
        pass

    # 尝试 2：相对路径 — 拼接 workspace 后解析
    rel = clean.replace('\\', '/').lstrip('/')
    if rel in ('', '.'):
        return ws
    resolved = (ws / rel).resolve()
    resolved_str = str(resolved)
    if resolved_str != ws_str and not resolved_str.startswith(ws_str + _os.sep):
        raise ValueError(f"演示模式下禁止访问 workspace 外的路径: {clean}")
    if resolved.is_dir():
        return resolved
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return resolved

def _force_rmtree(path: Path) -> None:
    """强制递归删除目录树，不使用 shutil.rmtree（避免 Windows 下改名残留）"""
    import os as _os, stat as _stat
    if not path.exists():
        return
    # 先递归删所有文件（chmod + 重试），再自底向上删空目录
    for root, dirs, files in _os.walk(str(path), topdown=False):
        for name in files:
            fp = _os.path.join(root, name)
            for _ in range(3):
                try:
                    _os.chmod(fp, _stat.S_IWRITE)
                    _os.unlink(fp)
                    break
                except Exception:
                    time.sleep(0.2)
        for name in dirs:
            dp = _os.path.join(root, name)
            for _ in range(3):
                try:
                    _os.rmdir(dp)
                    break
                except Exception:
                    time.sleep(0.2)
    # 最后删根目录本身
    for _ in range(3):
        try:
            _os.rmdir(str(path))
            break
        except Exception:
            time.sleep(0.3)
    if path.exists():
        logger.warning(f"删除 workspace 失败（残留）: {path}")

# ============================================================
# 认证配置
#   密码来源优先级：WEB_PASSWORD 环境变量 > auth.json > 首次启动自动生成随机密码
#   auth.json 支持明文或 "sha256:<hex>" 哈希，推荐哈希
# ============================================================

AUTH_FILE = _ROOT / "auth.json"

# 首次启动生成的随机密码（只在启动横幅中打印一次）
_BOOTSTRAP_PASSWORD: Optional[str] = None


def _hash_password(password: str) -> str:
    """把明文密码转换为 sha256:<hex> 形式"""
    import hashlib
    return "sha256:" + hashlib.sha256(password.encode("utf-8")).hexdigest()


def _verify_password(stored: str, given: str) -> bool:
    """校验密码：支持 sha256:<hex> 哈希与明文（明文仅为向后兼容）"""
    import hashlib
    import hmac
    if not stored or not given:
        return False
    if stored.startswith("sha256:"):
        expected = stored[len("sha256:"):].strip().lower()
        actual = hashlib.sha256(str(given).encode("utf-8")).hexdigest()
        return hmac.compare_digest(expected, actual)
    return hmac.compare_digest(str(stored), str(given))


def _load_auth_config() -> dict:
    """加载用户配置；缺失时生成随机密码写入 auth.json（哈希形式）"""
    global _BOOTSTRAP_PASSWORD
    users: dict = {}

    if AUTH_FILE.exists():
        try:
            with open(AUTH_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            loaded = data.get("users", {}) or {}
            # 过滤示例占位值
            users = {k: v for k, v in loaded.items() if v and v != "<CHANGE_ME>"}
            if users:
                logger.info(f"已加载 {len(users)} 个用户")
                for name, value in users.items():
                    if not str(value).startswith("sha256:"):
                        logger.warning(f"用户 {name} 的密码以明文保存，建议改为 sha256:<hex>")
        except Exception as e:
            logger.warning(f"加载 auth.json 失败: {e}")

    env_password = os.environ.get("WEB_PASSWORD")
    if env_password:
        users["admin"] = env_password
        return users

    if not users:
        import secrets
        password = secrets.token_urlsafe(12)
        users = {"admin": _hash_password(password)}
        try:
            with open(AUTH_FILE, "w", encoding="utf-8") as f:
                json.dump(
                    {"version": "1.0", "users": users},
                    f, indent=2, ensure_ascii=False,
                )
            logger.warning(f"未配置登录密码，已生成随机密码并写入 {AUTH_FILE}")
        except OSError as e:
            logger.error(f"写入 auth.json 失败: {e}")
        _BOOTSTRAP_PASSWORD = password

    return users


AUTH_CONFIG = _load_auth_config()


# ============================================================
# Flask 初始化钩子
# ============================================================

def get_agent() -> Agent:
    """获取全局 Agent 实例（懒初始化）"""
    global _agent
    if _agent is None:
        with _agent_lock:
            if _agent is None:
                logger.info("正在初始化 Agent...")
                _agent = initialize_agent()
                _agent.start_session()
                logger.info(f"Agent 初始化完成，会话: {_agent.current_session_id}")
    return _agent


# ============================================================
# 认证装饰器
# ============================================================

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return decorated_function


# ============================================================
# 路由：登录/登出
# ============================================================

@app.route("/login", methods=["GET", "POST"])
def login_page():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        expected_pwd = AUTH_CONFIG.get(username)
        if expected_pwd and _verify_password(expected_pwd, password):
            session["user"] = username
            session["login_time"] = time.time()
            next_url = request.args.get("next", "/")
            return redirect(next_url)
        return render_template("login.html", error="用户名或密码错误")
    return render_template("login.html", error=None)


@app.route("/logout")
def logout():
    session.pop("user", None)
    session.pop("login_time", None)
    return redirect(url_for("login_page"))


# ============================================================
# 路由：主页面
# ============================================================

@app.route("/")
@login_required
def index():
    agent = get_agent()
    status = agent.get_status()
    skills = agent.skill_manager.get_skill_names()
    sessions = agent.conversation_manager.list_sessions()
    demo_mode = agent.config.agent.demo_mode
    workspace = str(_get_workspace_dir())
    return render_template(
        "chat.html",
        user=session["user"],
        status=status,
        skills=sorted(skills),
        sessions=sessions,
        current_session=agent.current_session_id,
        model=status.get("model", "unknown"),
        base_url=status.get("base_url", ""),
        demo_mode=demo_mode,
        workspace=workspace,
    )


# ============================================================
# API：发送消息（流式 + 后台持续运行）
# ============================================================

@app.route("/api/chat", methods=["POST"])
@login_required
def api_chat():
    """发送消息，返回流式响应。即使浏览器断开，后台也继续执行并自动保存。"""
    data = request.get_json(silent=True) or {}
    text = data.get("message", "").strip()
    if not text:
        return jsonify({"error": "消息不能为空"}), 400

    agent = get_agent()
    session_id = agent.current_session_id

    # 检查是否有正在运行的任务
    with _tasks_lock:
        existing = _running_tasks.get(session_id)
        if existing and existing.get("status") in ("pending", "running"):
            return jsonify({
                "error": "当前会话有正在执行的任务，请等待完成",
                "status": existing["status"],
            }), 409

        chunk_queue = queue.Queue()
        chunks_list = []  # 保存所有 chunk 用于断线重连恢复
        _running_tasks[session_id] = {
            "status": "pending",
            "cancelled": False,
            "thread": None,
            "chunks": chunk_queue,
            "chunks_list": chunks_list,
            "started_at": time.time(),
        }

    def _run_background():
        """后台线程：执行对话处理，保障持久化保存"""
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            async def _process():
                # 关键：将 agent 切回本次请求的会话
                original_session = agent.current_session_id
                if original_session != session_id:
                    agent.switch_session(session_id)
                    logger.info(f"后台任务切回会话: {session_id} (原: {original_session})")

                conv = agent.get_current_conversation()
                if conv is None:
                    # 尝试从磁盘恢复
                    if session_id:
                        conv = agent.conversation_manager.load_conversation(session_id)
                    if conv is None:
                        agent.start_session(session_id or "")
                        conv = agent.get_current_conversation()
                msg_count_before = len(conv) if conv else 0
                conv_id_before = id(conv) if conv else 0
                logger.info(f"后台任务开始 [{session_id}]，{msg_count_before} 条消息，conv_id={conv_id_before}")

                stream_gen = agent.chat_stream(text)
                chunk_count = 0
                try:
                    async for chunk in stream_gen:
                        # 检查取消标志
                        with _tasks_lock:
                            task_info = _running_tasks.get(session_id)
                            if task_info and task_info.get("cancelled"):
                                logger.info(f"后台任务收到取消信号 [{session_id}]")
                                break
                        chunk_queue.put(chunk)
                        chunks_list.append(chunk)
                        chunk_count += 1
                        if chunk.get("type") in ("error", "done"):
                            break
                finally:
                    try:
                        await stream_gen.aclose()
                    except BaseException:
                        pass

                # chat_stream() 内部已做 auto_save + 记忆压缩 + 保存
                # 这里只做验证，不再重复保存（避免用旧引用覆盖 chat_stream 写入的文件）
                import os as _os
                save_dir = agent.conversation_manager.save_dir
                file_path = save_dir / f"{session_id}.json"
                if file_path.exists():
                    fsize = _os.path.getsize(file_path)
                    # 读取文件中的实际消息数来验证
                    try:
                        with open(file_path, "r", encoding="utf-8") as vf:
                            saved_data = json.load(vf)
                        saved_msgs = len(saved_data.get("messages", []))
                        logger.info(
                            f"后台任务完成 [{session_id}]，{chunk_count} chunks，"
                            f"初始 {msg_count_before} → 文件 {saved_msgs} 条消息，{fsize} bytes"
                        )
                    except Exception:
                        logger.info(f"后台任务完成 [{session_id}]，{chunk_count} chunks，文件 {fsize} bytes")
                else:
                    logger.error(f"后台任务完成 [{session_id}] 但会话文件不存在！chat_stream 保存可能失败")

                chunk_queue.put(None)
                with _tasks_lock:
                    if session_id in _running_tasks:
                        # 保留 cancelled 状态，不覆盖为 done
                        if _running_tasks[session_id].get("status") != "cancelled":
                            _running_tasks[session_id]["status"] = "done"

                if original_session and original_session != session_id:
                    # 检查当前 session 是否被其他请求修改
                    current_sid = agent.current_session_id
                    if current_sid == session_id:
                        # 当前 session 没被改过，才切换回去
                        try:
                            agent.switch_session(original_session)
                        except BaseException:
                            pass
                    else:
                        logger.info(
                            f"后台任务完成，但 session 已被切换 "
                            f"(原: {original_session}, 当前: {current_sid})，不切换回"
                        )
            loop.run_until_complete(_process())
        except BaseException as e:
            logger.error(f"后台任务异常 [{session_id}]: {type(e).__name__}: {e}", exc_info=True)
            # 异常兜底：原子写入保存
            try:
                import os as _os
                conv = agent.get_current_conversation()
                if conv:
                    save_dir = agent.conversation_manager.save_dir
                    tmp_path = save_dir / f"{session_id}.tmp"
                    file_path = save_dir / f"{session_id}.json"
                    with open(tmp_path, "w", encoding="utf-8") as f:
                        json.dump(conv.to_dict(), f, indent=2, ensure_ascii=False)
                        f.flush()
                        _os.fsync(f.fileno())
                    _os.replace(tmp_path, file_path)
                    logger.info(f"异常兜底保存 [{session_id}] ({len(conv)} 条消息)")
            except BaseException:
                pass
            with _tasks_lock:
                if session_id in _running_tasks:
                    _running_tasks[session_id]["status"] = "error"
                    _running_tasks[session_id]["error"] = str(e)
            chunk_queue.put({"type": "error", "content": str(e)})
            chunk_queue.put(None)
        finally:
            # 延迟清理 _running_tasks（给断线重连留窗口）
            def _delayed_cleanup():
                import time as _time
                # 取消的任务快速清理，正常完成的保留 10 秒
                with _tasks_lock:
                    task_info = _running_tasks.get(session_id)
                delay = 2 if (task_info and task_info.get("cancelled")) else 10
                _time.sleep(delay)
                with _tasks_lock:
                    if session_id in _running_tasks:
                        st = _running_tasks[session_id].get("status", "")
                        if st in ("done", "error", "cancelled"):
                            del _running_tasks[session_id]
                            logger.debug(f"清理任务记录 [{session_id}]")
            threading.Thread(target=_delayed_cleanup, daemon=True).start()
            try:
                loop.run_until_complete(asyncio.sleep(0))
                loop.run_until_complete(loop.shutdown_asyncgens())
            except BaseException:
                pass
            loop.close()

    thread = threading.Thread(target=_run_background, daemon=True)
    with _tasks_lock:
        _running_tasks[session_id]["thread"] = thread
        _running_tasks[session_id]["status"] = "running"
    thread.start()

    def generate():
        """SSE 生成器：从队列读取 chunk，客户端断开后停止但后台继续"""
        try:
            while True:
                # 检查取消标志
                with _tasks_lock:
                    task = _running_tasks.get(session_id)
                    if task and task.get("cancelled"):
                        yield f'data: {{"type":"done","content":"任务已取消"}}\n\n'
                        return

                try:
                    chunk = chunk_queue.get(timeout=1)
                except queue.Empty:
                    continue
                if chunk is None:
                    break
                yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
                if chunk.get("type") in ("done", "error"):
                    break
        except GeneratorExit:
            # 客户端断开连接 — 后台线程不受影响，继续执行
            logger.info(f"客户端断开连接，后台任务继续执行 [{session_id}]")
            return
        except Exception as e:
            logger.warning(f"SSE 生成器异常 [{session_id}]: {e}")

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "X-Content-Type-Options": "nosniff",
        }
    )


# ============================================================
# API：并行任务进度追踪 & 子任务取消
# ============================================================

@app.route("/api/task_progress/<group_id>")
@login_required
def api_task_progress(group_id):
    """轮询并行任务组的子任务进度"""
    from skills.parallel_task_skill import event_bus as pt_event_bus
    updates = []
    q = pt_event_bus._queues.get(group_id)
    if q:
        while not q.empty():
            try:
                updates.append(q.get_nowait())
            except Exception:
                break
    return jsonify({"group_id": group_id, "updates": updates})


@app.route("/api/task_active_group")
@login_required
def api_task_active_group():
    """获取当前活跃的并行任务组 ID"""
    from skills.parallel_task_skill import ParallelTaskSkill
    gid = ParallelTaskSkill._active_group_id
    return jsonify({"group_id": gid, "active": gid is not None})


@app.route("/api/task_cancel/<group_id>/<task_id>", methods=["POST"])
@login_required
def api_cancel_subtask(group_id, task_id):
    """取消并行任务组中的指定子任务"""
    from skills.parallel_task_skill import event_bus as pt_event_bus
    pt_event_bus.emit("cancel_subtask", group_id=group_id, task_id=task_id)
    logger.info(f"子任务取消请求: {group_id}/{task_id}")
    return jsonify({"success": True, "message": "取消请求已发送"})


# ============================================================
# API：取消正在执行的任务
# ============================================================

@app.route("/api/chat/cancel", methods=["POST"])
@login_required
def api_cancel_task():
    """取消当前会话正在执行的后台任务"""
    agent = get_agent()
    session_id = agent.current_session_id
    with _tasks_lock:
        task = _running_tasks.get(session_id)
        if task and task.get("status") in ("pending", "running"):
            task["cancelled"] = True
            task["status"] = "cancelled"
            logger.info(f"任务已取消 [{session_id}]")
            return jsonify({"success": True, "message": "任务已取消"})
    return jsonify({"success": False, "error": "没有正在运行的任务"}), 404


# ============================================================
# API：检查会话待处理状态（用于重连恢复）
# ============================================================

@app.route("/api/conversation/pending", methods=["GET"])
@login_required
def api_conversation_pending():
    """检查当前会话是否有后台任务，返回累积的流式输出。
       检测到任务完成时，在主线中执行持久化保存。"""
    agent = get_agent()
    session_id = agent.current_session_id
    last_index = request.args.get("last", 0, type=int)

    with _tasks_lock:
        task = _running_tasks.get(session_id)

    if task:
        chunks_list = task.get("chunks_list", [])
        new_chunks = chunks_list[last_index:] if isinstance(last_index, int) and last_index >= 0 else []
        status = task.get("status", "unknown")

        # 后台线程已做原子保存，这里不再重复保存（避免竞态覆盖）

        return jsonify({
            "pending": True,
            "status": status,
            "started_at": task.get("started_at", 0),
            "error": task.get("error", ""),
            "new_chunks": new_chunks,
            "total_chunks": len(chunks_list),
        })

    return jsonify({"pending": False, "status": "idle", "new_chunks": [], "total_chunks": 0})


# ============================================================
# API：获取对话历史
# ============================================================

@app.route("/api/conversation")
@login_required
def api_conversation():
    """获取当前对话历史"""
    agent = get_agent()
    conv = agent.get_current_conversation()
    if conv is None:
        return jsonify({"messages": []})
    messages = []
    for msg in conv.messages:
        m = {
            "role": msg.role,
            "content": msg.content,
            "timestamp": msg.timestamp,
        }
        if msg.tool_calls:
            m["tool_calls"] = [
                {"name": tc.get("function", {}).get("name", ""), "arguments": tc.get("function", {}).get("arguments", "")}
                for tc in msg.tool_calls
            ]
        if msg.name:
            m["name"] = msg.name
        messages.append(m)
    return jsonify({"messages": messages, "session_id": conv.session_id,
                     "summary": conv.summary})


# ============================================================
# API：技能列表
# ============================================================

@app.route("/api/skills")
@login_required
def api_skills():
    """获取所有可用技能"""
    agent = get_agent()
    skills = []
    for name, skill in sorted(agent.skill_manager._skills.items()):
        skills.append({
            "name": name,
            "description": skill.get_description(),
            "version": getattr(skill, "version", "1.0.0"),
        })
    return jsonify({"skills": skills, "count": len(skills)})


# ============================================================
# API：会话管理
# ============================================================

@app.route("/api/sessions")
@login_required
def api_sessions():
    """列出所有会话"""
    agent = get_agent()
    sessions = agent.conversation_manager.list_sessions()
    return jsonify({
        "sessions": sessions,
        "current": agent.current_session_id,
    })


@app.route("/api/sessions/new", methods=["POST"])
@login_required
def api_session_new():
    """创建新会话，可选自定义名称；演示模式下自动创建 workspace"""
    import re
    data = request.get_json(silent=True) or {}
    custom_name = data.get("name", "").strip()
    agent = get_agent()
    if custom_name:
        safe = re.sub(r'[^\w\u4e00-\u9fff-]', '_', custom_name)[:64].strip('_')
        if safe:
            from datetime import datetime
            session_id = f"{safe}_{datetime.now().strftime('%m%d_%H%M')}"
            agent.start_session(session_id)
            _get_workspace_dir(session_id)  # 确保 workspace 目录存在
            return jsonify({"success": True, "session_id": agent.current_session_id, "name": custom_name,
                            "demo_mode": agent.config.agent.demo_mode})
    agent.start_session()
    _get_workspace_dir(agent.current_session_id)
    return jsonify({"success": True, "session_id": agent.current_session_id,
                    "demo_mode": agent.config.agent.demo_mode})


@app.route("/api/sessions/switch", methods=["POST"])
@login_required
def api_session_switch():
    """切换会话"""
    data = request.get_json(silent=True) or {}
    session_id = data.get("session_id", "").strip()
    if not session_id:
        return jsonify({"success": False, "error": "缺少 session_id"}), 400
    agent = get_agent()
    if agent.switch_session(session_id):
        return jsonify({"success": True, "session_id": session_id})
    return jsonify({"success": False, "error": f"会话不存在: {session_id}"}), 404


@app.route("/api/sessions/delete", methods=["POST"])
@login_required
def api_session_delete():
    """删除会话（同步清理 workspace）"""
    data = request.get_json(silent=True) or {}
    session_id = data.get("session_id", "").strip()
    if not session_id:
        return jsonify({"success": False, "error": "缺少 session_id"}), 400
    agent = get_agent()
    if agent.conversation_manager.delete_conversation(session_id):
        # 同步删除 workspace 目录（处理 Windows 文件锁定）
        ws = _ROOT / "workspace" / session_id
        if ws.exists():
            _force_rmtree(ws)
            logger.info(f"已删除 workspace: {ws}")
        return jsonify({"success": True, "message": f"已删除: {session_id}"})
    return jsonify({"success": False, "error": f"删除失败: {session_id}"}), 404


# ============================================================
# API：系统命令
# ============================================================

@app.route("/api/command", methods=["POST"])
@login_required
def api_command():
    """执行系统命令（/help, /new, /list 等）"""
    data = request.get_json(silent=True) or {}
    cmd = data.get("command", "").strip()
    if not cmd:
        return jsonify({"error": "命令不能为空"}), 400

    agent = get_agent()
    result = _execute_system_command(agent, cmd)
    return jsonify(result)


def _execute_system_command(agent, cmd: str) -> dict:
    """模拟主 GUI 的系统命令处理"""
    parts = cmd.split(maxsplit=1)
    command = parts[0].lower()
    arg = parts[1] if len(parts) > 1 else ""

    if command in ("/quit", "/exit", "/q"):
        return {"type": "system", "message": "再见。请关闭浏览器。", "action": "quit"}

    elif command == "/help":
        help_text = """系统命令:
  /help            显示此帮助
  /new             开始新会话
  /list            列出所有会话
  /switch &lt;id&gt;    切换到指定会话
  /save            手动保存当前会话
  /status          显示当前状态
  /skills          列出所有可用技能
  /config          显示当前配置
  /clear           清空对话
  /fix &lt;id&gt;      修复指定会话的消息顺序
  /usage           显示 Token 用量"""
        return {"type": "system", "message": help_text}

    elif command == "/new":
        agent.start_session()
        return {"type": "system", "message": f"新会话: {agent.current_session_id}"}

    elif command == "/list":
        sessions = agent.conversation_manager.list_sessions()
        if sessions:
            s_list = "\n".join(
                f"  {s}{'  ← 当前' if s == agent.current_session_id else ''}"
                for s in sessions
            )
            return {"type": "system", "message": f"会话 ({len(sessions)}):\n{s_list}"}
        return {"type": "system", "message": "暂无保存的会话"}

    elif command == "/switch":
        if not arg:
            return {"type": "system", "message": "用法: /switch <session_id>"}
        if agent.switch_session(arg):
            return {"type": "system", "message": f"已切换到: {arg}"}
        return {"type": "system", "message": f"未找到会话: {arg}"}

    elif command == "/save":
        path = agent.save_current_conversation()
        return {"type": "system", "message": f"已保存: {path}" if path else "保存失败"}

    elif command == "/status":
        s = agent.get_status()
        text = "\n".join(f"  {k}: {v}" for k, v in s.items())
        return {"type": "system", "message": f"Agent 状态:\n{text}"}

    elif command == "/skills":
        names = agent.skill_manager.get_skill_names()
        return {"type": "system", "message": f"可用技能 ({len(names)}):\n" + "\n".join(f"  - {n}" for n in sorted(names))}

    elif command == "/config":
        return {"type": "system", "message": f"当前配置:\n{json.dumps(agent.config.to_dict(), indent=2, ensure_ascii=False)}"}

    elif command == "/usage":
        return {"type": "system", "message": agent.get_usage_summary()}

    elif command == "/fix":
        if not arg:
            return {"type": "system", "message": "用法: /fix <session_id>"}
        conv = agent.conversation_manager.load_conversation(arg.strip())
        if conv is None:
            return {"type": "system", "message": f"会话 {arg} 为空或不存在"}
        removed = conv.clean_messages()
        agent.conversation_manager.save_conversation(arg.strip())
        return {"type": "system", "message": f"✅ 会话 {arg} 已修复（{len(conv)} 条消息，移除 {removed} 条无效）"}

    elif command == "/clear":
        return {"type": "system", "message": "已清空", "action": "clear"}

    else:
        return {"type": "system", "message": f"未知命令: {command}  (/help 查看可用命令)"}


# ============================================================
# API：Agent 状态
# ============================================================

@app.route("/api/status")
@login_required
def api_status():
    """获取 Agent 状态"""
    agent = get_agent()
    status = agent.get_status()
    status["user"] = session.get("user", "unknown")
    return jsonify(status)


# ============================================================
# API：保存对话
# ============================================================

@app.route("/api/save", methods=["POST"])
@login_required
def api_save():
    """手动保存当前对话"""
    agent = get_agent()
    path = agent.save_current_conversation()
    return jsonify({"success": bool(path), "path": path})


# ============================================================
# API：文件浏览（演示模式仅限 workspace）
# ============================================================

@app.route("/api/files", methods=["POST"])
@login_required
def api_files():
    """浏览文件系统；演示模式下仅限当前会话 workspace"""
    import os as _os
    data = request.get_json(silent=True) or {}
    path = data.get("path", "").strip()

    try:
        if _is_demo_mode():
            abs_path = _resolve_demo_path(path or '.')
        else:
            # 非演示模式：默认展示 workspace，但允许浏览其他路径
            if not path or path == '.':
                abs_path = _get_workspace_dir()
            else:
                abs_path = Path(_os.path.abspath(path))
                forbidden = ["/etc", "/proc", "/sys", "/boot", "/dev", "/var", "/tmp", "/Windows", "/System32"]
                for f in forbidden:
                    if str(abs_path).lower().startswith(f.lower()):
                        return jsonify({"error": "禁止访问系统目录", "path": path}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 403

    if not abs_path.exists():
        return jsonify({"error": "路径不存在", "path": path}), 404

    if abs_path.is_file():
        try:
            content = abs_path.read_text(encoding="utf-8", errors="replace")
            return jsonify({
                "type": "file", "path": str(abs_path),
                "name": abs_path.name, "size": abs_path.stat().st_size,
                "content": content[:50000], "too_large": len(content) > 50000,
            })
        except Exception as e:
            return jsonify({"error": f"读取文件失败: {e}"}), 500

    # 目录
    items = []
    try:
        for entry in sorted(abs_path.iterdir()):
            if entry.name.startswith("."):
                continue
            try:
                items.append({
                    "name": entry.name, "path": str(entry),
                    "is_dir": entry.is_dir(),
                    "size": entry.stat().st_size if entry.is_file() else 0,
                })
            except OSError:
                pass
        return jsonify({
            "type": "dir", "path": str(abs_path),
            "name": abs_path.name or str(abs_path), "items": items,
        })
    except Exception as e:
        return jsonify({"error": f"读取目录失败: {e}"}), 500


# ============================================================a
# API：保存文件（演示模式仅限 workspace）
# ============================================================

@app.route("/api/files/save", methods=["POST"])
@login_required
def api_file_save():
    """保存文件内容"""
    import os as _os
    data = request.get_json(silent=True) or {}
    path = data.get("path", "").strip()
    content = data.get("content", "")

    if not path:
        return jsonify({"error": "缺少 path 参数"}), 400

    try:
        if _is_demo_mode():
            abs_path = _resolve_demo_path(path)
        else:
            abs_path = Path(_os.path.abspath(path))
            forbidden = ["/etc", "/proc", "/sys", "/boot", "/dev", "/var", "/tmp", "/Windows", "/System32"]
            for f in forbidden:
                if str(abs_path).lower().startswith(f.lower()):
                    return jsonify({"error": "禁止修改系统目录文件"}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 403

    if not abs_path.exists():
        return jsonify({"error": "文件不存在"}), 404
    if not abs_path.is_file():
        return jsonify({"error": "路径不是文件"}), 400

    try:
        abs_path.write_text(content, encoding="utf-8")
        logger.info(f"文件已保存: {abs_path} ({len(content)} 字符)")
        return jsonify({"success": True, "path": str(abs_path), "size": len(content)})
    except Exception as e:
        return jsonify({"error": f"保存失败: {e}"}), 500


# ============================================================
# API：创建文件/目录（演示模式仅限 workspace）
# ============================================================

@app.route("/api/files/create", methods=["POST"])
@login_required
def api_file_create():
    """创建新文件或新目录"""
    import os as _os
    data = request.get_json(silent=True) or {}
    parent_dir = data.get("parent", "").strip()
    name = data.get("name", "").strip()
    is_dir = data.get("is_dir", False)
    content = data.get("content", "")

    if not parent_dir or not name:
        return jsonify({"error": "缺少 parent 或 name 参数"}), 400
    if "/" in name or "\\" in name or name in (".", ".."):
        return jsonify({"error": "无效的文件名"}), 400

    try:
        if _is_demo_mode():
            abs_parent = _resolve_demo_path(parent_dir)
        else:
            abs_parent = Path(_os.path.abspath(parent_dir))
            forbidden = ["/etc", "/proc", "/sys", "/boot", "/dev", "/var", "/tmp", "/Windows", "/System32"]
            for f in forbidden:
                if str(abs_parent).lower().startswith(f.lower()):
                    return jsonify({"error": "禁止在系统目录中创建文件"}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 403

    if not abs_parent.is_dir():
        return jsonify({"error": "父目录不存在"}), 404

    new_path = abs_parent / name
    if new_path.exists():
        return jsonify({"error": f"已存在同名: {name}"}), 409

    try:
        if is_dir:
            new_path.mkdir(parents=True)
        else:
            new_path.write_text(content, encoding="utf-8")
        logger.info(f"{'目录' if is_dir else '文件'}已创建: {new_path}")
        return jsonify({"success": True, "path": str(new_path), "type": "dir" if is_dir else "file"})
    except Exception as e:
        return jsonify({"error": f"创建失败: {e}"}), 500


# ============================================================
# API：删除文件/目录（演示模式仅限 workspace）
# ============================================================

@app.route("/api/files/delete", methods=["POST"])
@login_required
def api_file_delete():
    """删除文件或目录"""
    import os as _os, shutil as _shutil
    data = request.get_json(silent=True) or {}
    path = data.get("path", "").strip()
    recursive = data.get("recursive", False)

    if not path:
        return jsonify({"error": "缺少 path 参数"}), 400

    try:
        if _is_demo_mode():
            abs_path = _resolve_demo_path(path)
        else:
            abs_path = Path(_os.path.abspath(path))
            forbidden = ["/etc", "/proc", "/sys", "/boot", "/dev", "/var", "/tmp", "/Windows", "/System32"]
            for f in forbidden:
                if str(abs_path).lower().startswith(f.lower()):
                    return jsonify({"error": "禁止删除受保护路径"}), 403
    except ValueError as e:
        return jsonify({"error": str(e)}), 403

    if not abs_path.exists():
        return jsonify({"error": "路径不存在"}), 404

    try:
        if abs_path.is_file():
            abs_path.unlink()
        elif abs_path.is_dir():
            if recursive:
                _shutil.rmtree(abs_path)
            else:
                abs_path.rmdir()
        logger.info(f"已删除: {abs_path}")
        return jsonify({"success": True, "path": str(abs_path)})
    except Exception as e:
        return jsonify({"error": f"删除失败: {e}"}), 500


# ============================================================
# API：重置会话
# ============================================================

@app.route("/api/reset", methods=["POST"])
@login_required
def api_reset():
    """重置当前会话内容"""
    agent = get_agent()
    agent.reset_session()
    return jsonify({"success": True, "message": "会话已重置"})


# ============================================================
# 主入口
# ============================================================

def create_app():
    """创建并配置 Flask 应用（用于 WSGI 服务器）"""
    return app


def main():
    """启动 Web 服务器"""
    import argparse
    parser = argparse.ArgumentParser(description="AI Agent Web GUI")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址")
    parser.add_argument("--port", type=int, default=5000, help="监听端口")
    parser.add_argument("--debug", action="store_true", help="调试模式")
    parser.add_argument("-c", "--config", help="配置文件路径")
    args = parser.parse_args()

    # 初始化 Agent
    global _agent
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    logger.info(f"正在初始化 Agent（配置: {args.config or '默认'}）...")
    _agent = initialize_agent(args.config)
    _agent.start_session()
    logger.info(f"Agent 就绪 | 模型: {_agent.config.openai.model} | 技能: {len(_agent.skill_manager.get_all_skills())} 个")

    password_hint = (
        _BOOTSTRAP_PASSWORD
        if _BOOTSTRAP_PASSWORD
        else "见 auth.json 或 WEB_PASSWORD 环境变量"
    )

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        logger.warning(
            f"监听地址为 {args.host}（非本机回环）。该界面可调用本地命令与文件技能，"
            f"请勿直接暴露到公网，务必配置网络访问控制。"
        )

    print(f"""
╔══════════════════════════════════════════════════╗
║        AI Agent Web GUI v2.0                    ║
╠══════════════════════════════════════════════════╣
║  访问地址: http://{args.host}:{args.port}
║  登录账号: admin
║  登录密码: {password_hint}
╚══════════════════════════════════════════════════╝
    """)

    app.run(host=args.host, port=args.port, debug=args.debug, threaded=True)


if __name__ == "__main__":
    main()
