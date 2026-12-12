"""
文件操作技能 - 提供文件读写、目录管理等操作
"""
import os
from pathlib import Path
from typing import Optional

from framework.skill_base import BaseSkill, SkillResult


class ReadFileSkill(BaseSkill):
    """读取文件内容"""
    name = "read_file"
    description = "读取指定文件的内容，支持指定编码"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "读取指定路径的文件内容",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": {
                            "type": "string",
                            "description": "要读取的文件路径（绝对路径或相对路径）"
                        },
                        "encoding": {
                            "type": "string",
                            "description": "文件编码，默认为 utf-8",
                            "default": "utf-8"
                        }
                    },
                    "required": ["file_path"]
                }
            }
        }

    async def execute(self, file_path: str, encoding: str = "utf-8") -> SkillResult:
        try:
            path = Path(file_path)
            if not path.exists():
                return SkillResult.fail(f"文件不存在: {file_path}")
            if not path.is_file():
                return SkillResult.fail(f"路径不是文件: {file_path}")
            content = path.read_text(encoding=encoding)
            # 限制返回长度
            max_len = 10000
            if len(content) > max_len:
                content = content[:max_len] + f"\n\n...（文件过长，仅显示前 {max_len} 字符）"
            return SkillResult.ok(content)
        except Exception as e:
            return SkillResult.fail(f"读取文件失败: {e}")


class WriteFileSkill(BaseSkill):
    """写入文件内容"""
    name = "write_file"
    description = "写入内容到指定文件（覆盖模式）"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "将内容写入指定文件（会覆盖已有内容）",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": {
                            "type": "string",
                            "description": "要写入的文件路径（绝对路径或相对路径）"
                        },
                        "content": {
                            "type": "string",
                            "description": "要写入的文件内容"
                        },
                        "encoding": {
                            "type": "string",
                            "description": "文件编码，默认为 utf-8",
                            "default": "utf-8"
                        }
                    },
                    "required": ["file_path", "content"]
                }
            }
        }

    async def execute(self, file_path: str, content: str,
                      encoding: str = "utf-8") -> SkillResult:
        try:
            path = Path(file_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding=encoding)
            return SkillResult.ok(f"文件已写入: {file_path} ({len(content)} 字符)")
        except Exception as e:
            return SkillResult.fail(f"写入文件失败: {e}")


class AppendFileSkill(BaseSkill):
    """追加内容到文件"""
    name = "append_file"
    description = "追加内容到指定文件末尾"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "将内容追加到指定文件末尾",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file_path": {
                            "type": "string",
                            "description": "要追加的文件路径"
                        },
                        "content": {
                            "type": "string",
                            "description": "要追加的内容"
                        },
                        "encoding": {
                            "type": "string",
                            "description": "文件编码，默认为 utf-8",
                            "default": "utf-8"
                        }
                    },
                    "required": ["file_path", "content"]
                }
            }
        }

    async def execute(self, file_path: str, content: str,
                      encoding: str = "utf-8") -> SkillResult:
        try:
            path = Path(file_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding=encoding) as f:
                f.write(content)
            return SkillResult.ok(f"内容已追加到: {file_path}")
        except Exception as e:
            return SkillResult.fail(f"追加文件失败: {e}")


class ListDirectorySkill(BaseSkill):
    """列出目录内容"""
    name = "list_directory"
    description = "列出指定目录的文件和子目录"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "列出指定目录下的所有文件和子目录",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "dir_path": {
                            "type": "string",
                            "description": "要列出的目录路径"
                        },
                        "pattern": {
                            "type": "string",
                            "description": "文件匹配模式（如 *.py），可选"
                        }
                    },
                    "required": ["dir_path"]
                }
            }
        }

    async def execute(self, dir_path: str, pattern: Optional[str] = None) -> SkillResult:
        try:
            path = Path(dir_path)
            if not path.exists():
                return SkillResult.fail(f"目录不存在: {dir_path}")
            if not path.is_dir():
                return SkillResult.fail(f"路径不是目录: {dir_path}")

            if pattern:
                items = list(path.glob(pattern))
            else:
                items = list(path.iterdir())

            result = []
            for item in sorted(items, key=lambda x: (not x.is_dir(), x.name)):
                if item.is_dir():
                    result.append(f"📁 {item.name}/")
                else:
                    size = item.stat().st_size
                    size_str = format_size(size)
                    result.append(f"📄 {item.name} ({size_str})")

            total = len(result)
            result.insert(0, f"📂 {dir_path} ({total} 个项目):")
            result.insert(1, "-" * 40)

            return SkillResult.ok("\n".join(result))
        except Exception as e:
            return SkillResult.fail(f"列出目录失败: {e}")


class DeleteFileSkill(BaseSkill):
    """删除文件或目录"""
    name = "delete_file"
    description = "删除文件或空目录"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "删除指定的文件或空目录",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "要删除的文件或目录路径"
                        },
                        "recursive": {
                            "type": "boolean",
                            "description": "是否递归删除目录（非空目录需要此选项）",
                            "default": False
                        }
                    },
                    "required": ["path"]
                }
            }
        }

    async def execute(self, path: str, recursive: bool = False) -> SkillResult:
        try:
            # 参数类型防御
            if not isinstance(path, str):
                path = str(path)
            if isinstance(recursive, str):
                recursive = recursive.lower() in ("true", "1", "yes")
            elif not isinstance(recursive, bool):
                recursive = bool(recursive)

            p = Path(path)
            if not p.exists():
                return SkillResult.fail(f"路径不存在: {path}")

            if p.is_file():
                p.unlink()
                return SkillResult.ok(f"文件已删除: {path}")
            elif p.is_dir():
                if recursive:
                    import shutil
                    shutil.rmtree(p)
                    return SkillResult.ok(f"目录已递归删除: {path}")
                else:
                    p.rmdir()  # 只能删除空目录
                    return SkillResult.ok(f"空目录已删除: {path}")
        except Exception as e:
            return SkillResult.fail(f"删除失败: {e}")


def format_size(size: int) -> str:
    """格式化文件大小"""
    if size < 1024:
        return f"{size}B"
    elif size < 1024 * 1024:
        return f"{size / 1024:.1f}KB"
    else:
        return f"{size / 1024 / 1024:.1f}MB"
