"""
示例技能 - 展示如何开发一个新的 Skill
本文件作为开发新技能的参考模板
"""
import datetime
from typing import Optional

from framework.skill_base import BaseSkill, SkillResult


class GetTimeSkill(BaseSkill):
    """
    获取当前时间的技能
    这是一个简单的示例，展示 Skill 开发的标准流程
    """
    name = "get_time"
    description = "获取当前日期和时间信息"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "获取当前的日期、时间、时区等信息",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "format": {
                            "type": "string",
                            "description": "时间格式: full（完整）/ date（仅日期）/ time（仅时间）/ timestamp（时间戳）",
                            "enum": ["full", "date", "time", "timestamp"],
                            "default": "full"
                        },
                        "timezone": {
                            "type": "string",
                            "description": "时区名称（可选），如 Asia/Shanghai",
                        }
                    }
                }
            }
        }

    async def execute(self, format: str = "full",
                      timezone: Optional[str] = None) -> SkillResult:
        try:
            now = datetime.datetime.now()

            if format == "date":
                result = f"当前日期: {now.strftime('%Y-%m-%d')}"
            elif format == "time":
                result = f"当前时间: {now.strftime('%H:%M:%S')}"
            elif format == "timestamp":
                result = f"当前时间戳: {int(now.timestamp())}"
            else:
                result = (
                    f"当前时间: {now.strftime('%Y-%m-%d %H:%M:%S')}\n"
                    f"星期: {['一','二','三','四','五','六','日'][now.weekday()]}\n"
                    f"时间戳: {int(now.timestamp())}"
                )

            if timezone:
                result += f"\n请求的时区: {timezone}（注意：需要安装 pytz 库以获取准确时区转换）"

            return SkillResult.ok(result)
        except Exception as e:
            return SkillResult.fail(f"获取时间失败: {e}")


class CalculatorSkill(BaseSkill):
    """
    计算器技能 - 执行数学计算
    展示更复杂的参数定义
    """
    name = "calculator"
    description = "执行数学计算，支持加减乘除、幂运算等"
    version = "1.0.0"
    author = "system"

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": "执行数学表达式计算，支持 +, -, *, /, **, % 等运算符",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "expression": {
                            "type": "string",
                            "description": "数学表达式，如 '2 + 3 * 4' 或 '2 ** 10'"
                        },
                        "precision": {
                            "type": "integer",
                            "description": "小数精度，默认 4 位",
                            "default": 4
                        }
                    },
                    "required": ["expression"]
                }
            }
        }

    async def execute(self, expression: str, precision: int = 4) -> SkillResult:
        try:
            # 安全检查：只允许数学表达式
            allowed_chars = set("0123456789.+-*/%()**eE ")
            clean_expr = expression.replace("**", "^")  # 临时替换判断
            for c in clean_expr:
                if c not in allowed_chars and c != "^":
                    return SkillResult.fail(f"表达式包含不允许的字符: '{c}'")

            # 将 ^ 替换回 **
            safe_expr = expression.replace("^", "**")

            # 使用内置的 eval 执行（仅限于数学运算）
            # 注意：实际生产环境建议使用更安全的方式，如 numexpr 库
            result = eval(safe_expr, {"__builtins__": {}}, {})

            if isinstance(result, (int, float)):
                formatted = f"{result:.{precision}f}" if isinstance(result, float) else str(result)
                return SkillResult.ok(f"{expression} = {formatted}")
            else:
                return SkillResult.ok(f"{expression} = {result}")

        except ZeroDivisionError:
            return SkillResult.fail("除数不能为零")
        except Exception as e:
            return SkillResult.fail(f"计算失败: {e}")
