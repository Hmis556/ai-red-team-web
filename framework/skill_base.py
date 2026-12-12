"""
Skill 基类 - 所有技能模块的抽象基类
定义标准化的技能接口，便于接入新技能
"""
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional


class SkillResult:
    """技能执行的结果封装"""

    def __init__(self, success: bool, data: Any = None, error: Optional[str] = None):
        self.success = success
        self.data = data
        self.error = error

    def to_openai_tool_result(self) -> dict:
        """转换为 OpenAI 工具调用结果格式"""
        if self.success:
            content = str(self.data) if self.data is not None else "操作已完成"
        else:
            content = f"错误: {self.error}"
        return {
            "content": content
        }

    @classmethod
    def ok(cls, data: Any = None) -> "SkillResult":
        return cls(success=True, data=data)

    @classmethod
    def fail(cls, error: str) -> "SkillResult":
        return cls(success=False, error=error)


class BaseSkill(ABC):
    """所有技能模块的抽象基类"""

    # 技能元数据
    name: str = ""                          # 技能名称（唯一标识）
    description: str = ""                   # 技能描述
    version: str = "1.0.0"                  # 版本号
    author: str = "system"                  # 作者

    def __init__(self):
        if not self.name:
            self.name = self.__class__.__name__
        self._validate_metadata()

    def _validate_metadata(self):
        """校验元数据完整性"""
        assert self.name, f"Skill {self.__class__.__name__} must have a name"
        assert self.description, f"Skill {self.name} must have a description"

    @abstractmethod
    def get_openai_tool_definition(self) -> Dict[str, Any]:
        """
        获取 OpenAI 工具定义格式
        返回符合 OpenAI function calling 规范的字典
        {
            "type": "function",
            "function": {
                "name": "...",
                "description": "...",
                "parameters": {...}
            }
        }
        """
        raise NotImplementedError

    @abstractmethod
    async def execute(self, **kwargs) -> SkillResult:
        """
        执行技能
        参数由 OpenAI 根据 parameters schema 自动填充
        """
        raise NotImplementedError

    def get_name(self) -> str:
        return self.name

    def get_description(self) -> str:
        return self.description


class SkillGroup:
    """
    技能组 - 将多个相关技能组合在一起
    方便按领域组织和管理技能
    """

    def __init__(self, name: str, description: str = ""):
        self.name = name
        self.description = description
        self.skills: List[BaseSkill] = []

    def add_skill(self, skill: BaseSkill) -> "SkillGroup":
        self.skills.append(skill)
        return self

    def get_tool_definitions(self) -> List[Dict[str, Any]]:
        return [s.get_openai_tool_definition() for s in self.skills]

    def find_skill(self, name: str) -> Optional[BaseSkill]:
        for s in self.skills:
            if s.get_name() == name:
                return s
        return None
