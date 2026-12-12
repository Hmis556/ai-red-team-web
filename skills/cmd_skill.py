"""
命令执行技能 - 提供系统命令执行操作
"""
import asyncio
import locale
import subprocess
import sys
from typing import Optional

from framework.skill_base import BaseSkill, SkillResult

_sys_enc = locale.getpreferredencoding(False)


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode(_sys_enc, errors="replace")


class RunCommandSkill(BaseSkill):
    """执行系统命令"""
    name = "run_command"
    description = "执行系统命令（cmd/shell 命令）并返回输出结果"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "在系统中执行一条命令并返回输出结果，支持管道和重定向",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "command": {
                            "type": "string",
                            "description": "要执行的命令"
                        },
                        "timeout": {
                            "type": "integer",
                            "description": "命令超时时间（秒），默认 30 秒",
                            "default": 30
                        },
                        "work_dir": {
                            "type": "string",
                            "description": "工作目录（可选，默认当前目录）"
                        }
                    },
                    "required": ["command"]
                }
            }
        }

    async def execute(self, command: str, timeout: int = 30,
                      work_dir: Optional[str] = None) -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(command, str):
                command = str(command)
            if not isinstance(timeout, int):
                try:
                    timeout = int(timeout)
                except (ValueError, TypeError):
                    timeout = 30
            if work_dir is not None and not isinstance(work_dir, str):
                work_dir = str(work_dir)

            # 安全检查：阻止危险命令
            if not self._is_safe_command(command):
                return SkillResult.fail(
                    f"命令被安全策略拦截（禁止使用交互式或危险命令）: {command[:100]}"
                )

            # 使用 asyncio 创建子进程
            process = await asyncio.create_subprocess_shell(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=work_dir,
                shell=True,
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(), timeout=timeout
                )
            except asyncio.TimeoutError:
                process.kill()
                return SkillResult.fail(f"命令执行超时（{timeout}秒）: {command[:100]}")

            stdout_str = _decode(stdout).strip()
            stderr_str = _decode(stderr).strip()

            # 构建返回结果
            result_parts = []
            if stdout_str:
                # 限制输出长度
                max_len = 8000
                if len(stdout_str) > max_len:
                    stdout_str = stdout_str[:max_len] + f"\n\n...（输出过长，截断至 {max_len} 字符）"
                result_parts.append(stdout_str)

            if stderr_str:
                result_parts.append(f"[STDERR]\n{stderr_str[:3000]}")

            result_parts.append(f"\n[退出码: {process.returncode}]")

            return SkillResult.ok("\n".join(result_parts))

        except FileNotFoundError:
            return SkillResult.fail(f"命令未找到，请检查命令是否存在: {command[:100]}")
        except Exception as e:
            return SkillResult.fail(f"执行命令失败: {type(e).__name__}: {e}")

    @staticmethod
    def _is_safe_command(command: str) -> bool:
        """
        安全检查：阻止明显危险的命令
        这只是一个基本的安全检查，实际使用时应根据需求加强
        """
        # 转小写用于匹配
        cmd_lower = command.strip().lower()

        # 阻止交互式命令（可能导致阻塞）
        interactive_commands = [
            " vim", " nano", " emacs", " less ", " more ", " top", " htop",
            " ftp ", " telnet", " ssh ", " mysql", " psql",
        ]
        for ic in interactive_commands:
            if ic in cmd_lower:
                return False

        return True


class RunPythonSkill(BaseSkill):
    """执行 Python 代码"""
    name = "run_python"
    description = "执行一段 Python 代码并返回输出结果"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "执行一段 Python 代码并返回标准输出和标准错误",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "code": {
                            "type": "string",
                            "description": "要执行的 Python 代码"
                        },
                        "timeout": {
                            "type": "integer",
                            "description": "执行超时时间（秒），默认 15 秒",
                            "default": 15
                        }
                    },
                    "required": ["code"]
                }
            }
        }

    async def execute(self, code: str, timeout: int = 15) -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(code, str):
                code = str(code)
            if not isinstance(timeout, int):
                try:
                    timeout = int(timeout)
                except (ValueError, TypeError):
                    timeout = 15

            process = await asyncio.create_subprocess_exec(
                sys.executable, "-c", code,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(), timeout=timeout
                )
            except asyncio.TimeoutError:
                process.kill()
                return SkillResult.fail("Python 代码执行超时")

            stdout_str = _decode(stdout).strip()
            stderr_str = _decode(stderr).strip()

            result_parts = []
            if stdout_str:
                result_parts.append(stdout_str)
            if stderr_str:
                result_parts.append(f"[STDERR]\n{stderr_str}")
            result_parts.append(f"[退出码: {process.returncode}]")

            return SkillResult.ok("\n".join(result_parts))

        except Exception as e:
            return SkillResult.fail(f"执行 Python 代码失败: {e}")
