"""
技能守则更新技能 (Update Skills Guide Skill)
允许用户手动更新 SKILLS_GUIDE.md，新增技能说明、修改使用守则等
"""
import os
from typing import Optional

from framework.skill_base import BaseSkill, SkillResult


# 守则文件路径（项目根目录）
GUIDE_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "SKILLS_GUIDE.md")


class UpdateSkillsGuideSkill(BaseSkill):
    """
    更新技能使用守则 - 允许用户手动更新 SKILLS_GUIDE.md 的内容
    可用于新增技能说明、修改使用注意事项、更新组合策略等
    """
    name = "update_skills_guide"
    description = "更新/修改 AI 技能使用守则（SKILLS_GUIDE.md），可新增技能说明、修改注意事项、更新组合策略"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": (
                    "更新 AI 技能使用守则（SKILLS_GUIDE.md）。"
                    "支持：新增技能说明、修改已有技能的注意事项、更新组合策略、增删章节。"
                    "操作模式：append（追加到末尾）/ replace_section（替换指定章节）/ rewrite（完全重写）"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "content": {
                            "type": "string",
                            "description": "要更新/添加的内容，支持 Markdown 格式"
                        },
                        "mode": {
                            "type": "string",
                            "description": "更新模式：append（追加到末尾）/ replace_section（替换指定章节）/ rewrite（完全重写）",
                            "enum": ["append", "replace_section", "rewrite"],
                            "default": "append"
                        },
                        "section_title": {
                            "type": "string",
                            "description": "要替换的章节标题（mode=replace_section 时需要），如 '### 1️⃣ 信息收集类' 或 '## 📌 核心原则'"
                        },
                        "reason": {
                            "type": "string",
                            "description": "更新原因说明（可选），便于追踪变更记录"
                        }
                    },
                    "required": ["content"]
                }
            }
        }

    async def execute(
        self,
        content: str,
        mode: str = "append",
        section_title: Optional[str] = None,
        reason: Optional[str] = None,
    ) -> SkillResult:
        try:
            # 参数类型防御
            if isinstance(content, list):
                content = "\n".join(str(item) for item in content)
            elif not isinstance(content, str):
                content = str(content)
            if not isinstance(mode, str):
                mode = str(mode) if mode else "append"
            if section_title is not None and not isinstance(section_title, str):
                section_title = str(section_title)
            if reason is not None and not isinstance(reason, str):
                reason = str(reason)

            # mode 枚举校验
            valid_modes = {"append", "replace_section", "rewrite"}
            if mode not in valid_modes:
                return SkillResult.fail(f"无效的 mode 参数: '{mode}'，可选值: {', '.join(sorted(valid_modes))}")

            # 确保文件存在
            if not os.path.exists(GUIDE_FILE):
                return SkillResult.fail(f"守则文件不存在: {GUIDE_FILE}")

            # 读取当前内容
            with open(GUIDE_FILE, "r", encoding="utf-8") as f:
                current_content = f.read()

            if mode == "rewrite":
                # 完全重写
                new_content = content

            elif mode == "replace_section":
                # 替换指定章节
                if not section_title:
                    return SkillResult.fail("replace_section 模式需要指定 section_title 参数")

                # 查找章节起始位置
                section_start = current_content.find(section_title)
                if section_start == -1:
                    return SkillResult.fail(f"未找到章节: '{section_title}'")

                # 查找下一个同级或上级标题作为结束位置
                # 确定当前标题级别
                level = 0
                for ch in section_title:
                    if ch == '#':
                        level += 1
                    else:
                        break

                # 找下一个同级别或更高级别的标题
                section_end = len(current_content)
                search_start = section_start + len(section_title)
                # 查找下一个 # 开头的行
                lines = current_content[search_start:].split('\n')
                end_line_offset = 0
                for i, line in enumerate(lines):
                    stripped = line.strip()
                    if stripped.startswith('#'):
                        # 检查标题级别
                        hl = 0
                        for ch in stripped:
                            if ch == '#':
                                hl += 1
                            else:
                                break
                        if hl <= level:
                            end_line_offset = search_start + sum(len(l) + 1 for l in lines[:i])
                            section_end = end_line_offset
                            break

                # 替换内容
                before = current_content[:section_start]
                after = current_content[section_end:]
                new_content = before + section_title + "\n" + content.strip() + "\n" + after

            else:  # append
                # 追加到末尾
                separator = "\n\n---\n" if not current_content.endswith("\n") else "\n---\n"
                new_content = current_content.rstrip() + separator + content.strip() + "\n"

            # 写入文件
            with open(GUIDE_FILE, "w", encoding="utf-8") as f:
                f.write(new_content)

            # 统计变更
            old_lines = current_content.count('\n') + 1
            new_lines = new_content.count('\n') + 1

            result_parts = [
                f"✅ 技能守则更新成功！",
                f"   文件: {GUIDE_FILE}",
                f"   模式: {mode}",
                f"   行数: {old_lines} → {new_lines} 行 ({new_lines - old_lines:+d})",
            ]
            if reason:
                result_parts.append(f"   原因: {reason}")
            result_parts.append(f"\n   💡 下次对话时，AI 将自动参考更新后的守则")

            return SkillResult.ok("\n".join(result_parts))

        except PermissionError:
            return SkillResult.fail(f"权限不足，无法写入文件: {GUIDE_FILE}")
        except Exception as e:
            return SkillResult.fail(f"更新技能守则失败: {type(e).__name__}: {e}")


class ReadSkillsGuideSkill(BaseSkill):
    """
    读取技能使用守则 - 查看当前 SKILLS_GUIDE.md 的内容
    """
    name = "read_skills_guide"
    description = "查看当前的 AI 技能使用守则（SKILLS_GUIDE.md）内容"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "查看当前的 AI 技能使用守则（SKILLS_GUIDE.md），了解所有技能的用法、参数和注意事项",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "section": {
                            "type": "string",
                            "description": "可选，只查看特定章节的关键词，如 '信息收集'、'安全审计'、'登录' 等"
                        },
                        "max_length": {
                            "type": "integer",
                            "description": "返回内容的最大字符数，默认 4000",
                            "default": 4000
                        }
                    }
                }
            }
        }

    async def execute(self, section: Optional[str] = None, max_length: int = 4000) -> SkillResult:
        try:
            # 参数类型防御
            if section is not None and not isinstance(section, str):
                section = str(section)
            if not isinstance(max_length, int):
                try:
                    max_length = int(max_length)
                except (ValueError, TypeError):
                    max_length = 4000

            if not os.path.exists(GUIDE_FILE):
                return SkillResult.fail(f"守则文件不存在: {GUIDE_FILE}")

            with open(GUIDE_FILE, "r", encoding="utf-8") as f:
                content = f.read()

            if section:
                # 按关键词筛选章节
                lines = content.split('\n')
                filtered = []
                in_section = False
                for line in lines:
                    if line.startswith('#'):
                        in_section = section.lower() in line.lower()
                    if in_section:
                        filtered.append(line)

                if not filtered:
                    return SkillResult.ok(f"未找到包含 '{section}' 的章节。\n\n提示：尝试其他关键词，或调用本技能时不传 section 参数查看全部内容。")

                content = '\n'.join(filtered)
                if not content.strip():
                    return SkillResult.ok(f"未找到包含 '{section}' 的章节。")

            if len(content) > max_length:
                content = content[:max_length] + f"\n\n......（内容过长，仅显示前 {max_length} 个字符）"

            return SkillResult.ok(
                f"📖 技能使用守则\n"
                f"{'='*50}\n\n"
                f"{content}"
            )

        except Exception as e:
            return SkillResult.fail(f"读取技能守则失败: {type(e).__name__}: {e}")
