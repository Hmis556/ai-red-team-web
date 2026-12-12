"""
技能管理器 - 负责发现、注册和管理所有技能模块
支持自动发现技能类、按需加载
"""
import importlib
import inspect
import json
import logging
import pkgutil
from pathlib import Path
from typing import Dict, List, Optional, Type, Any

from framework.skill_base import BaseSkill, SkillGroup, SkillResult

logger = logging.getLogger(__name__)


class SkillManager:
    """
    技能管理器
    提供技能注册、发现、调用的统一入口
    """

    def __init__(self):
        self._skills: Dict[str, BaseSkill] = {}       # name -> skill instance
        self._groups: Dict[str, SkillGroup] = {}      # group name -> group
        self._skill_classes: Dict[str, Type[BaseSkill]] = {}  # 存储未实例化的类

    # ----------------------------------------------------------------
    # 注册
    # ----------------------------------------------------------------

    def register_skill(self, skill: BaseSkill) -> "SkillManager":
        """注册单个技能实例"""
        name = skill.get_name()
        if name in self._skills:
            logger.warning(f"技能 '{name}' 已存在，将被覆盖")
        self._skills[name] = skill
        logger.info(f"注册技能: {name} - {skill.get_description()}")
        return self

    def register_skill_class(self, skill_class: Type[BaseSkill]) -> "SkillManager":
        """注册技能类（延迟实例化）"""
        name = getattr(skill_class, "name", None) or skill_class.__name__
        self._skill_classes[name] = skill_class
        logger.info(f"注册技能类: {name}")
        return self

    def register_group(self, group: SkillGroup) -> "SkillManager":
        """注册技能组"""
        if group.name in self._groups:
            logger.warning(f"技能组 '{group.name}' 已存在，将被覆盖")
        self._groups[group.name] = group
        for skill in group.skills:
            self._skills[skill.get_name()] = skill
        return self

    def unregister_skill(self, name: str) -> bool:
        """注销技能"""
        if name in self._skills:
            del self._skills[name]
            logger.info(f"注销技能: {name}")
            return True
        return False

    # ----------------------------------------------------------------
    # 自动发现
    # ----------------------------------------------------------------

    def discover_skills(self, package_name: str = "skills") -> int:
        """
        自动发现 skills 包下所有 BaseSkill 子类并注册
        返回注册数量
        """
        count = 0
        try:
            import skills as skills_pkg
        except ImportError:
            logger.warning("无法导入 skills 包")
            return 0

        prefix = f"{package_name}."
        for importer, modname, ispkg in pkgutil.walk_packages(
            skills_pkg.__path__, prefix=prefix
        ):
            if modname.endswith("skill_manager"):
                continue  # 跳过自身
            try:
                module = importlib.import_module(modname)
                for name, obj in inspect.getmembers(module, inspect.isclass):
                    if (issubclass(obj, BaseSkill) and obj is not BaseSkill
                            and not inspect.isabstract(obj)):
                        try:
                            instance = obj()
                            self.register_skill(instance)
                            count += 1
                        except Exception as e:
                            logger.error(f"实例化技能 {name} 失败: {e}")
            except Exception as e:
                logger.debug(f"加载模块 {modname} 失败: {e}")

        logger.info(f"自动发现并注册了 {count} 个技能")
        return count

    def discover_skills_from_dir(self, directory: str) -> int:
        """从指定目录发现技能"""
        count = 0
        dir_path = Path(directory)
        if not dir_path.exists() or not dir_path.is_dir():
            logger.warning(f"目录不存在: {directory}")
            return 0

        # 将目录添加到 sys.path
        import sys
        abs_path = str(dir_path.parent.resolve())
        if abs_path not in sys.path:
            sys.path.insert(0, abs_path)

        pkg_name = dir_path.name
        for file_path in dir_path.glob("*.py"):
            if file_path.name.startswith("_") or file_path.name == "skill_manager.py":
                continue
            modname = f"{pkg_name}.{file_path.stem}"
            try:
                module = importlib.import_module(modname)
                for name, obj in inspect.getmembers(module, inspect.isclass):
                    if (issubclass(obj, BaseSkill) and obj is not BaseSkill
                            and not inspect.isabstract(obj)):
                        try:
                            instance = obj()
                            self.register_skill(instance)
                            count += 1
                        except Exception as e:
                            logger.error(f"实例化技能 {name} 失败: {e}")
            except Exception as e:
                logger.debug(f"加载模块 {modname} 失败: {e}")

        return count

    # ----------------------------------------------------------------
    # 查询
    # ----------------------------------------------------------------

    def get_skill(self, name: str) -> Optional[BaseSkill]:
        """获取指定名称的技能"""
        return self._skills.get(name)

    def get_all_skills(self) -> List[BaseSkill]:
        """获取所有已注册的技能"""
        return list(self._skills.values())

    def get_all_tool_definitions(self) -> List[Dict[str, Any]]:
        """
        获取所有技能的 OpenAI 工具定义列表
        直接用于 OpenAI API 的 tools 参数
        """
        return [s.get_openai_tool_definition() for s in self._skills.values()]

    def get_skill_names(self) -> List[str]:
        return list(self._skills.keys())

    def has_skill(self, name: str) -> bool:
        return name in self._skills

    # ----------------------------------------------------------------
    # 执行
    # ----------------------------------------------------------------

    async def execute_skill(self, name: str, params: Optional[Dict[str, Any]] = None,
                            **kwargs) -> SkillResult:
        """执行指定名称的技能（兼容 params 字典和 **kwargs 两种调用方式）"""
        # 合并参数：**kwargs 优先级高于 params
        if params is None:
            params = {}
        params = {**params, **kwargs}

        skill = self.get_skill(name)
        if skill is None:
            return SkillResult.fail(f"未找到技能: {name}")

        # 参数预校验：检查 skill 的 execute 方法签名
        sig = inspect.signature(skill.execute)
        missing = []
        for p_name, p_param in sig.parameters.items():
            if p_name == "kwargs" or p_name == "args":
                continue
            if p_param.default is inspect.Parameter.empty and p_name not in params:
                missing.append(p_name)

        if missing:
            return SkillResult.fail(
                f"参数不足: 调用 '{name}' 缺少必要参数: {', '.join(missing)}。"
                f"请提供完整参数后再试。"
            )

        # 参数类型强制转换
        params = self._coerce_params(skill, params)

        try:
            # 传入 params 字典，技能内部会按需解包
            return await skill.execute(**params)
        except TypeError as e:
            return SkillResult.fail(f"参数错误: 调用 '{name}' 时参数不匹配: {e}")
        except Exception as e:
            logger.exception(f"执行技能 '{name}' 时发生异常")
            return SkillResult.fail(f"技能执行异常: {type(e).__name__}: {e}")

    def _coerce_params(self, skill: BaseSkill, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        根据技能的 OpenAI tool definition 中的参数 schema，强制转换参数类型
        解决 LLM 传递非预期类型导致的 AttributeError/TypeError 问题
        """
        try:
            tool_def = skill.get_openai_tool_definition()
            schema_props = tool_def.get("function", {}).get("parameters", {}).get("properties", {})
        except Exception:
            return params

        coerced = {}
        for key, value in params.items():
            if key not in schema_props:
                coerced[key] = value
                continue

            expected_type = schema_props[key].get("type", "string")

            if value is None:
                coerced[key] = value
                continue

            if expected_type == "string":
                if isinstance(value, (dict, list)):
                    coerced[key] = json.dumps(value, ensure_ascii=False)
                elif not isinstance(value, str):
                    coerced[key] = str(value)
                else:
                    coerced[key] = value

            elif expected_type == "boolean":
                if isinstance(value, str):
                    coerced[key] = value.lower() in ("true", "1", "yes")
                elif isinstance(value, (int, float)):
                    coerced[key] = bool(value)
                else:
                    coerced[key] = value

            elif expected_type == "integer":
                if isinstance(value, str):
                    try:
                        coerced[key] = int(value)
                    except (ValueError, TypeError):
                        coerced[key] = value
                elif isinstance(value, float):
                    coerced[key] = int(value)
                else:
                    coerced[key] = value

            elif expected_type == "number":
                if isinstance(value, str):
                    try:
                        coerced[key] = float(value)
                    except (ValueError, TypeError):
                        coerced[key] = value
                else:
                    coerced[key] = value

            elif expected_type == "array":
                if isinstance(value, str):
                    try:
                        parsed = json.loads(value)
                        if isinstance(parsed, list):
                            coerced[key] = parsed
                        else:
                            coerced[key] = value
                    except (json.JSONDecodeError, TypeError):
                        coerced[key] = value
                else:
                    coerced[key] = value

            elif expected_type == "object":
                if isinstance(value, str):
                    try:
                        parsed = json.loads(value)
                        if isinstance(parsed, dict):
                            coerced[key] = parsed
                        else:
                            coerced[key] = value
                    except (json.JSONDecodeError, TypeError):
                        coerced[key] = value
                else:
                    coerced[key] = value
            else:
                coerced[key] = value

        return coerced

    # ----------------------------------------------------------------
    # 工具方法
    # ----------------------------------------------------------------

    def print_skill_list(self) -> None:
        """打印所有已注册技能的信息"""
        print(f"\n{'='*60}")
        print(f"  已注册技能 ({len(self._skills)} 个)")
        print(f"{'='*60}")
        for name, skill in sorted(self._skills.items()):
            print(f"  📦 {name}")
            print(f"     描述: {skill.get_description()}")
            print(f"     版本: {skill.version}")
            print(f"     作者: {skill.author}")
            print()

    def get_skill_manifest(self) -> str:
        """
        生成技能清单文本，供 system prompt 使用
        让 AI 在对话开始时就清楚知道自己有哪些能力
        """
        if not self._skills:
            return "（暂无可用技能）"

        lines = []
        lines.append("## 可用技能清单")
        lines.append("")
        for name, skill in sorted(self._skills.items()):
            desc = skill.get_description()
            lines.append(f"- **{name}**: {desc}")
        lines.append("")
        lines.append("请根据用户需求选择合适的技能来完成任务。")
        lines.append("如果某个技能的描述不清晰或执行失败，请尝试换一种方式调用或告知用户。")
        return "\n".join(lines)
