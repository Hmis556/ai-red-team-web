"""
并行任务处理技能 - parallel_task
支持 AI 一次性发起多个独立子任务并行执行，每个子任务独立监控，失败回退
"""
import asyncio
import json
import logging
import time
import traceback
import queue
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Any, Callable, Set, Union

from framework.skill_base import BaseSkill, SkillResult

logger = logging.getLogger(__name__)

# ============================================================
# 枚举与常量
# ============================================================

class SubTaskStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    RETRYING = "retrying"
    ROLLED_BACK = "rolled_back"
    CANCELLED = "cancelled"

class TaskStrategy(Enum):
    PARALLEL_ALL = "parallel_all"           # 全部同时执行
    PARALLEL_BATCH = "parallel_batch"       # 分批执行
    SEQUENTIAL_FALLBACK = "sequential_fallback"  # 并行后失败串行重试

# ============================================================
# 数据结构
# ============================================================

@dataclass
class RollbackAction:
    """回退操作记录"""
    task_id: str
    task_name: str
    action_desc: str           # 描述做了什么
    rollback_func: Optional[Callable] = None  # 回退函数（async）
    rollback_args: tuple = ()
    rollbackable: bool = True  # 是否可回退

@dataclass
class SubTask:
    """单个子任务"""
    id: str
    name: str
    skill_name: str
    skill_args: Dict[str, Any] = field(default_factory=dict)
    status: SubTaskStatus = SubTaskStatus.PENDING
    result: Optional[SkillResult] = None
    retry_count: int = 0
    max_retries: int = 2
    start_time: float = 0.0
    end_time: float = 0.0
    duration: float = 0.0
    progress: float = 0.0          # 0.0 ~ 1.0
    progress_msg: str = ""          # 进度描述
    rollback_actions: List[RollbackAction] = field(default_factory=list)
    rollbackable: bool = True       # 整个任务是否可回退
    error_detail: str = ""
    cancelled: bool = False
    empty_result: bool = False      # 结果是否为空

    @property
    def is_terminal(self) -> bool:
        return self.status in (
            SubTaskStatus.DONE, SubTaskStatus.FAILED,
            SubTaskStatus.ROLLED_BACK, SubTaskStatus.CANCELLED
        )

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name,
            "skill": self.skill_name,
            "status": self.status.value,
            "retry_count": self.retry_count,
            "duration": round(self.duration, 2),
            "progress": self.progress,
            "progress_msg": self.progress_msg,
            "error": self.error_detail[:200] if self.error_detail else "",
            "empty_result": self.empty_result,
            "result_summary": (str(self.result.data)[:200]
                               if self.result and self.result.success else ""),
        }

@dataclass
class TaskGroup:
    """任务组"""
    id: str
    name: str
    tasks: List[SubTask] = field(default_factory=list)
    strategy: TaskStrategy = TaskStrategy.PARALLEL_ALL
    max_concurrency: int = 5
    rollback_on_failure: bool = False
    delay_between_batches: float = 0.5
    start_time: float = 0.0
    end_time: float = 0.0
    cancelled: bool = False

@dataclass
class TaskResult:
    """聚合结果"""
    group_id: str
    group_name: str
    total: int
    succeeded: int
    failed: int
    rolled_back: int
    cancelled: int
    duration: float
    tasks_detail: List[Dict] = field(default_factory=list)
    summary: str = ""


# ============================================================
# 事件总线（用于与 GUI 通信）
# ============================================================

class TaskEventBus:
    """任务事件总线 — 单例，解耦技能与 GUI"""
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._listeners: Dict[str, List[Callable]] = {}
            cls._instance._queues: Dict[str, queue.Queue] = {}
        return cls._instance

    def register_listener(self, event_type: str, callback: Callable):
        """注册事件监听器"""
        if event_type not in self._listeners:
            self._listeners[event_type] = []
        self._listeners[event_type].append(callback)

    def unregister_listener(self, event_type: str, callback: Callable):
        if event_type in self._listeners:
            self._listeners[event_type] = [
                cb for cb in self._listeners[event_type] if cb != callback
            ]

    def register_queue(self, group_id: str, q: queue.Queue):
        self._queues[group_id] = q

    def unregister_queue(self, group_id: str):
        self._queues.pop(group_id, None)

    def emit(self, event_type: str, **data):
        """发送事件到所有监听器"""
        if event_type in self._listeners:
            for cb in self._listeners[event_type]:
                try:
                    cb(**data)
                except Exception as e:
                    logger.warning(f"事件回调失败 [{event_type}]: {e}")

    def push_update(self, group_id: str, update: dict):
        """向指定任务组的队列推送更新"""
        q = self._queues.get(group_id)
        if q:
            try:
                q.put_nowait(update)
            except queue.Full:
                pass


# 全局事件总线实例
event_bus = TaskEventBus()


# ============================================================
# ParallelTaskSkill 主类
# ============================================================

class ParallelTaskSkill(BaseSkill):
    """
    并行任务处理技能
    一次发起多个子任务并行执行，带独立监控窗口和失败回退机制
    """
    name = "parallel_task"
    description = (
        "并行任务处理：一次性发起多个独立子任务并行执行。"
        "支持三种策略：parallel_all(全部并行)、parallel_batch(分批并行)、"
        "sequential_fallback(并行后失败串行重试)。"
        "每个子任务可有独立的失败回退操作。"
    )
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": (
                    "并行执行多个独立任务。适合：同时扫描多个域名、批量审计多个JS文件、"
                    "并发Fuzz多个参数、同时收集多个目标信息等场景。"
                    "每个任务有独立的重试和回退机制，执行进度可通过监控窗口查看。"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "tasks": {
                            "type": "array",
                            "description": (
                                "任务列表。每项包含：name(任务名称)、"
                                "skill(要调用的技能名称)、args(技能参数对象)"
                                "、max_retries(最大重试次数,默认2)。"
                            ),
                            "items": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string", "description": "任务名称"},
                                    "skill": {"type": "string", "description": "要调用的技能名称，如 asset_scan、js_audit、web_fetch 等"},
                                    "args": {"type": "object", "description": "技能参数"},
                                    "max_retries": {"type": "integer", "description": "最大重试次数，默认2", "default": 2}
                                },
                                "required": ["skill"]
                            }
                        },
                        "group_name": {
                            "type": "string",
                            "description": "任务组名称（用于监控窗口标题），默认自动生成"
                        },
                        "strategy": {
                            "type": "string",
                            "enum": ["parallel_all", "parallel_batch", "sequential_fallback"],
                            "description": (
                                "并行策略：parallel_all=全部同时执行、"
                                "parallel_batch=分批执行(每批max_concurrency个)、"
                                "sequential_fallback=先并行，失败的任务串行重试"
                            ),
                            "default": "parallel_all"
                        },
                        "max_concurrency": {
                            "type": "integer",
                            "description": "最大并发数，默认5",
                            "default": 5
                        },
                        "rollback_on_failure": {
                            "type": "boolean",
                            "description": (
                                "是否在任一任务失败时回退全部已完成任务。"
                                "注意：扫描类任务无需回退，写文件类任务建议开启"
                            ),
                            "default": False
                        }
                    },
                    "required": ["tasks"]
                }
            }
        }

    # ----------------------------------------------------------------
    # 主执行入口
    # ----------------------------------------------------------------

    async def execute(
        self,
        tasks: Union[List[Dict[str, Any]], str, None] = None,
        group_name: str = "",
        strategy: str = "parallel_all",
        max_concurrency: int = 5,
        rollback_on_failure: bool = False,
    ) -> SkillResult:
        try:
            # 1. 解析任务列表（兼容 list 和 JSON string）
            if tasks is None:
                return SkillResult.fail("缺少 tasks 参数")

            if isinstance(tasks, list):
                tasks_list = tasks
            elif isinstance(tasks, str):
                try:
                    tasks_list = json.loads(tasks)
                except json.JSONDecodeError as e:
                    return SkillResult.fail(f"tasks 参数 JSON 格式错误: {e}")
            else:
                return SkillResult.fail(f"tasks 参数类型错误: {type(tasks).__name__}")

            if not tasks_list:
                return SkillResult.fail("任务列表为空")

            if len(tasks_list) > 20:
                return SkillResult.fail(f"任务数超过上限 (20)，当前: {len(tasks_list)}")

            # 2. 构建 TaskGroup
            group_id = f"tg_{int(time.time() * 1000)}"
            group = TaskGroup(
                id=group_id,
                name=group_name or f"并行任务组 #{group_id[-6:]}",
                strategy=TaskStrategy(strategy),
                max_concurrency=min(max_concurrency, 10),
                rollback_on_failure=rollback_on_failure,
            )

            for i, t in enumerate(tasks_list):
                if not isinstance(t, dict):
                    return SkillResult.fail(f"任务[{i}]格式错误，每项应为对象")

                skill_name = t.get("skill", "")
                if not skill_name:
                    return SkillResult.fail(f"任务[{i}]缺少 skill 字段")

                subtask = SubTask(
                    id=f"{group_id}_st{i}",
                    name=t.get("name", f"子任务{i + 1}"),
                    skill_name=skill_name,
                    skill_args=t.get("args", {}),
                    max_retries=t.get("max_retries", 2),
                )
                group.tasks.append(subtask)

            # 3. 注册事件队列和取消监听
            import queue as _queue
            _progress_queue = _queue.Queue(maxsize=500)
            event_bus.register_queue(group_id, _progress_queue)

            def _on_cancel_subtask(**kwargs):
                if kwargs.get("group_id") == group.id:
                    for t in group.tasks:
                        if t.id == kwargs.get("task_id") and not t.is_terminal:
                            t.cancelled = True
                            t.status = SubTaskStatus.CANCELLED
                            t.progress_msg = "用户取消"
                            self._emit_task_update(group.id, t)

            event_bus.register_listener("cancel_subtask", _on_cancel_subtask)

            # 记录活跃 group_id（供前端轮询进度）
            ParallelTaskSkill._active_group_id = group_id

            # 4. 通知 GUI 创建监控窗口
            event_bus.emit("task_group_start", group=group)

            # 5. 执行
            group.start_time = time.time()
            result = await self._execute_group(group)
            group.end_time = time.time()
            result.duration = group.end_time - group.start_time

            # 6. 清理事件监听和队列
            event_bus.unregister_listener("cancel_subtask", _on_cancel_subtask)
            event_bus.unregister_queue(group_id)
            ParallelTaskSkill._active_group_id = None

            # 7. 通知 GUI 完成
            event_bus.emit("task_group_done", group_id=group_id, result=result)
            # 同时向监控窗口队列推送完成事件（用于更新窗口内统计）
            event_bus.push_update(group_id, {
                "type": "group_done",
                "total": result.total,
                "succeeded": result.succeeded,
                "failed": result.failed,
                "rolled_back": result.rolled_back,
                "duration": result.duration,
            })

            return SkillResult.ok(result.summary)

        except Exception as e:
            logger.exception("并行任务执行异常")
            return SkillResult.fail(f"并行任务执行失败: {type(e).__name__}: {e}")

    # ----------------------------------------------------------------
    # 策略执行
    # ----------------------------------------------------------------

    async def _execute_group(self, group: TaskGroup) -> TaskResult:
        if group.strategy == TaskStrategy.PARALLEL_ALL:
            return await self._execute_parallel_all(group)
        elif group.strategy == TaskStrategy.PARALLEL_BATCH:
            return await self._execute_parallel_batch(group)
        elif group.strategy == TaskStrategy.SEQUENTIAL_FALLBACK:
            return await self._execute_sequential_fallback(group)
        else:
            return await self._execute_parallel_all(group)

    async def _execute_parallel_all(self, group: TaskGroup) -> TaskResult:
        """全部并行执行"""
        semaphore = asyncio.Semaphore(group.max_concurrency)

        async def run_one(task: SubTask):
            async with semaphore:
                await self._run_subtask(task, group)

        tasks_coro = [run_one(t) for t in group.tasks]
        await asyncio.gather(*tasks_coro, return_exceptions=True)

        return self._build_result(group)

    async def _execute_parallel_batch(self, group: TaskGroup) -> TaskResult:
        """分批并行执行"""
        batch_size = group.max_concurrency
        tasks = group.tasks

        for i in range(0, len(tasks), batch_size):
            if group.cancelled:
                break
            batch = tasks[i:i + batch_size]

            semaphore = asyncio.Semaphore(batch_size)

            async def run_one(task: SubTask):
                async with semaphore:
                    await self._run_subtask(task, group)

            await asyncio.gather(*[run_one(t) for t in batch], return_exceptions=True)

            # 批次间延迟
            if i + batch_size < len(tasks):
                await asyncio.sleep(group.delay_between_batches)

                # 检查是否需要回退
                if group.rollback_on_failure:
                    failed = [t for t in tasks[:i + batch_size] if t.status == SubTaskStatus.FAILED]
                    if failed:
                        await self._rollback_all(tasks, group)
                        break

        return self._build_result(group)

    async def _execute_sequential_fallback(self, group: TaskGroup) -> TaskResult:
        """先全部并行，失败的任务串行重试"""
        # 第一阶段：全部并行
        await self._execute_parallel_all(group)

        # 第二阶段：失败的任务串行重试
        failed_tasks = [t for t in group.tasks if t.status == SubTaskStatus.FAILED]
        for task in failed_tasks:
            if group.cancelled:
                break
            task.retry_count = 0  # 重置计数
            await self._run_subtask(task, group)

            if group.rollback_on_failure and task.status == SubTaskStatus.FAILED:
                await self._rollback_all(group.tasks, group)
                break

        return self._build_result(group)

    # ----------------------------------------------------------------
    # 子任务执行
    # ----------------------------------------------------------------

    async def _run_subtask(self, task: SubTask, group: TaskGroup):
        """执行单个子任务（含重试）"""
        if group.cancelled or task.cancelled:
            return

        sm = ParallelTaskSkill._skill_manager
        if sm is None:
            task.status = SubTaskStatus.FAILED
            task.error_detail = "SkillManager 未注入，无法执行子任务"
            task.progress_msg = "SkillManager 未注入"
            self._emit_task_update(group.id, task)
            return

        while task.retry_count <= task.max_retries:
            if group.cancelled or task.cancelled:
                task.status = SubTaskStatus.CANCELLED
                break

            if task.retry_count > 0:
                task.status = SubTaskStatus.RETRYING
            else:
                task.status = SubTaskStatus.RUNNING

            task.start_time = time.time()
            self._emit_task_update(group.id, task)
            event_bus.emit("subtask_start", group_id=group.id, task=task)

            try:
                # 调用目标技能
                result = await sm.execute_skill(task.skill_name, **task.skill_args)

                task.end_time = time.time()
                task.duration = task.end_time - task.start_time

                if result.success:
                    # 检查结果是否为空
                    if self._is_result_empty(result):
                        # 结果为空，标记为"无发现"
                        task.status = SubTaskStatus.DONE
                        task.result = result
                        task.progress = 1.0
                        task.progress_msg = "完成（无发现）"
                        task.empty_result = True  # 标记为空结果
                    else:
                        task.status = SubTaskStatus.DONE
                        task.result = result
                        task.progress = 1.0
                        task.progress_msg = "完成"
                        # 记录回退操作
                        self._record_rollback_action(task)
                else:
                    task.error_detail = result.error or "未知错误"
                    if task.retry_count < task.max_retries:
                        task.retry_count += 1
                        task.progress_msg = f"失败，准备重试 ({task.retry_count}/{task.max_retries})"
                        self._emit_task_update(group.id, task)
                        event_bus.emit("subtask_retry", group_id=group.id, task=task)
                        await asyncio.sleep(1.0)  # 重试前等待
                        continue
                    else:
                        task.status = SubTaskStatus.FAILED
                        task.progress = 0.0
                        task.progress_msg = f"失败(已重试{task.max_retries}次)"

            except Exception as e:
                task.end_time = time.time()
                task.duration = task.end_time - task.start_time
                task.error_detail = f"{type(e).__name__}: {e}"
                task.progress_msg = f"异常: {e}"

                if task.retry_count < task.max_retries:
                    task.retry_count += 1
                    await asyncio.sleep(1.0)
                    continue
                else:
                    task.status = SubTaskStatus.FAILED

            break  # 成功或最终失败，跳出循环

        self._emit_task_update(group.id, task)
        event_bus.emit("subtask_done", group_id=group.id, task=task)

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
    # 回退机制
    # ----------------------------------------------------------------

    def _record_rollback_action(self, task: SubTask):
        """记录任务的可回退操作"""
        # 根据技能类型自动推断回退操作
        skill = task.skill_name

        if skill == "write_file":
            file_path = task.skill_args.get("file_path", "")
            if file_path:
                task.rollback_actions.append(RollbackAction(
                    task_id=task.id,
                    task_name=task.name,
                    action_desc=f"删除文件: {file_path}",
                    rollback_func=self._rollback_delete_file,
                    rollback_args=(file_path,),
                ))
        elif skill == "append_file":
            task.rollbackable = False  # 追加操作无法回退
        elif skill == "run_command":
            task.rollbackable = False  # 命令执行无法回退
        elif skill == "api_login":
            platform = task.skill_args.get("platform", "")
            account = task.skill_args.get("username", "")
            if platform and account:
                task.rollback_actions.append(RollbackAction(
                    task_id=task.id,
                    task_name=task.name,
                    action_desc=f"删除凭证: {platform}/{account}",
                    rollback_func=self._rollback_delete_credential,
                    rollback_args=(platform, account),
                ))

    async def _rollback_delete_file(self, file_path: str):
        """回退：删除文件"""
        import os
        try:
            if os.path.exists(file_path):
                os.remove(file_path)
                logger.info(f"回退：已删除文件 {file_path}")
        except Exception as e:
            logger.warning(f"回退失败（删除文件 {file_path}）: {e}")

    async def _rollback_delete_credential(self, platform: str, account: str):
        """回退：删除凭证"""
        try:
            from framework.credential_manager import CredentialManager
            cm = CredentialManager()
            cm.delete_credential(platform, account)
            logger.info(f"回退：已删除凭证 {platform}/{account}")
        except Exception as e:
            logger.warning(f"回退失败（删除凭证 {platform}/{account}）: {e}")

    async def _rollback_all(self, tasks: List[SubTask], group: TaskGroup):
        """回退全部已完成任务"""
        logger.warning(f"触发全量回退，任务组: {group.id}")
        event_bus.emit("rollback_start", group_id=group.id)

        # 逆序回退（后执行的先回退）
        rollback_items = []
        for t in reversed(tasks):
            if t.status == SubTaskStatus.DONE and t.rollbackable:
                for action in t.rollback_actions:
                    rollback_items.append((t, action))

        for task, action in rollback_items:
            if action.rollback_func:
                try:
                    await action.rollback_func(*action.rollback_args)
                    task.status = SubTaskStatus.ROLLED_BACK
                except Exception as e:
                    logger.warning(f"回退子任务 [{task.name}] 失败: {e}")
            else:
                task.status = SubTaskStatus.ROLLED_BACK

            self._emit_task_update(group.id, task)

        event_bus.emit("rollback_done", group_id=group.id)

    # ----------------------------------------------------------------
    # 结果聚合
    # ----------------------------------------------------------------

    def _build_result(self, group: TaskGroup) -> TaskResult:
        succeeded = sum(1 for t in group.tasks if t.status == SubTaskStatus.DONE)
        failed = sum(1 for t in group.tasks if t.status == SubTaskStatus.FAILED)
        rolled_back = sum(1 for t in group.tasks if t.status == SubTaskStatus.ROLLED_BACK)
        cancelled = sum(1 for t in group.tasks if t.status == SubTaskStatus.CANCELLED)
        empty_results = sum(1 for t in group.tasks if t.empty_result)

        lines = []
        lines.append("=" * 60)
        lines.append(f"  📊 并行任务报告: {group.name}")
        lines.append("=" * 60)
        lines.append(f"  策略: {group.strategy.value} | 并发: {group.max_concurrency}")
        lines.append(f"  总计: {len(group.tasks)} | ✅成功: {succeeded} | ❌失败: {failed}"
                     f" | ↩回退: {rolled_back} | ⏹取消: {cancelled}")
        if empty_results > 0:
            lines.append(f"  ⚠️ 无发现: {empty_results} 个任务返回空结果")
        lines.append(f"  耗时: {group.end_time - group.start_time:.1f}s")
        lines.append("")

        for t in group.tasks:
            icon = {
                SubTaskStatus.DONE: "✅",
                SubTaskStatus.FAILED: "❌",
                SubTaskStatus.ROLLED_BACK: "↩",
                SubTaskStatus.CANCELLED: "⏹",
            }.get(t.status, "⏳")

            line = f"  {icon} {t.name}: {t.status.value}"
            if t.empty_result:
                line += "（无发现）"
            if t.duration > 0:
                line += f" ({t.duration:.1f}s)"
            if t.retry_count > 0:
                line += f" [重试{t.retry_count}次]"
            if t.error_detail:
                line += f"\n    错误: {t.error_detail[:150]}"
            if t.result and t.result.success and t.result.data:
                summary = str(t.result.data)[:120].replace("\n", " ")
                line += f"\n    结果: {summary}"
            lines.append(line)

        lines.append("")
        lines.append("=" * 60)

        return TaskResult(
            group_id=group.id,
            group_name=group.name,
            total=len(group.tasks),
            succeeded=succeeded,
            failed=failed,
            rolled_back=rolled_back,
            cancelled=cancelled,
            duration=group.end_time - group.start_time,
            tasks_detail=[t.to_dict() for t in group.tasks],
            summary="\n".join(lines),
        )

    # ----------------------------------------------------------------
    # 事件与进度
    # ----------------------------------------------------------------

    def _emit_task_update(self, group_id: str, task: SubTask):
        """向 GUI 推送任务状态更新"""
        event_bus.push_update(group_id, {
            "type": "task_update",
            "task": task.to_dict(),
        })

    # SkillManager 引用（由外部注入）
    _skill_manager = None
    # 当前活跃的任务组 ID（用于前端轮询进度）
    _active_group_id: Optional[str] = None

    @classmethod
    def set_skill_manager(cls, sm):
        cls._skill_manager = sm
