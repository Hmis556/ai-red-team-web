"""
配置模块 - 集中管理所有配置项
支持环境变量覆盖，支持从配置文件读取
"""
import os
import json
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import List, Optional


@dataclass
class OpenAIConfig:
    """OpenAI API 相关配置"""
    api_key: str = "sk-your-api-key"
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o"
    max_tokens: int = 4096
    temperature: float = 0.7
    top_p: float = 1.0
    frequency_penalty: float = 0.0
    presence_penalty: float = 0.0
    # 是否校验 API 端点的 TLS 证书。仅在对接自签名证书的内网网关时才应设为 false。
    verify_ssl: bool = True


@dataclass
class ConversationConfig:
    """对话历史管理相关配置"""
    save_dir: str = "history"
    max_history_turns: int = 50          # 单次加载的最大对话轮次
    auto_save: bool = True               # 是否自动保存
    save_format: str = "json"            # 保存格式: json / jsonl


@dataclass
class MemoryConfig:
    """记忆压缩相关配置"""
    enabled: bool = True
    compression_threshold_tokens: int = 50000   # 超过多少 token 触发压缩
    summary_model: str = ""                      # 用于摘要的模型（为空则使用主模型）
    preserve_recent_turns: int = 10              # 压缩时保留最近 N 轮完整对话
    min_compression_ratio: float = 0.7           # 摘要最大为原文大小的比例（必须 < 1.0）


@dataclass
class AgentConfig:
    """Agent 整体配置"""
    system_prompt: str = "你是一个有用的 AI 助手..."
    name: str = "AI-Agent"
    max_retries: int = 3
    request_timeout: int = 120
    enable_markdown: bool = True
    demo_mode: bool = False
    workspace_base_files: list = field(default_factory=lambda: [
        "SKILLS_GUIDE.md",
        "basefuzz/子域名字典.txt",
        "basefuzz/api_wordlist.txt",
        "workflows/信息收集.md",
    ])


@dataclass
class ParallelConfig:
    """并行任务处理相关配置"""
    max_concurrency: int = 20          # 最大并发子任务数
    default_retries: int = 3          # 默认重试次数
    task_timeout: int = 300           # 单个子任务超时（秒）
    rollback_on_failure: bool = False # 默认是否回退
    batch_delay: float = 0.5          # 批次间隔（秒）


@dataclass
class SrcHunterConfig:
    """SRC Hunter 漏洞挖掘工作流配置"""
    enabled: bool = True                          # 是否启用
    default_timebox: str = "6h"                   # 默认时间盒: 6h/单日/HVV/月度
    oob_server: str = ""                          # OOB 测试服务器地址（如 interactsh）
    session_db: str = "workspace/src_hunter_sessions.db"  # 工作流状态数据库路径
    references_path: str = "skills/lib/src_hunter_references"  # 参考资料路径


@dataclass
class AppConfig:
    """应用总配置"""
    openai: OpenAIConfig = field(default_factory=OpenAIConfig)
    conversation: ConversationConfig = field(default_factory=ConversationConfig)
    memory: MemoryConfig = field(default_factory=MemoryConfig)
    agent: AgentConfig = field(default_factory=AgentConfig)
    parallel: ParallelConfig = field(default_factory=ParallelConfig)
    src_hunter: SrcHunterConfig = field(default_factory=SrcHunterConfig)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "AppConfig":
        cfg = cls()
        for section, values in data.items():
            if hasattr(cfg, section):
                section_cfg = getattr(cfg, section)
                for key, val in values.items():
                    if hasattr(section_cfg, key):
                        setattr(section_cfg, key, val)
        return cfg


# 默认配置文件路径
CONFIG_FILE = Path(__file__).parent / "config.json"


def _load_config_file() -> dict:
    """从 JSON 配置文件加载"""
    if CONFIG_FILE.exists():
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            pass
    return {}


def _ensure_config_file() -> None:
    """首次运行时从 config.example.json 生成 config.json（不覆盖已有文件）"""
    if CONFIG_FILE.exists():
        return
    example = CONFIG_FILE.parent / "config.example.json"
    if not example.exists():
        return
    try:
        import shutil
        shutil.copyfile(str(example), str(CONFIG_FILE))
    except OSError:
        return
    import logging
    logging.getLogger(__name__).warning(
        "未找到 config.json，已从 config.example.json 生成；"
        "请填入你的 API Key（或设置 OPENAI_API_KEY 环境变量）"
    )


def _apply_env_overrides(cfg: AppConfig) -> None:
    """环境变量覆盖配置"""
    env_map = {
        "OPENAI_API_KEY": ("openai", "api_key"),
        "OPENAI_BASE_URL": ("openai", "base_url"),
        "OPENAI_MODEL": ("openai", "model"),
        "OPENAI_VERIFY_SSL": ("openai", "verify_ssl"),
        "AGENT_SYSTEM_PROMPT": ("agent", "system_prompt"),
        "AGENT_NAME": ("agent", "name"),
        "HISTORY_SAVE_DIR": ("conversation", "save_dir"),
        "MEMORY_ENABLED": ("memory", "enabled"),
    }
    for env_key, (section, attr) in env_map.items():
        val = os.environ.get(env_key)
        if val is not None:
            section_cfg = getattr(cfg, section)
            # 类型转换
            expected_type = type(getattr(section_cfg, attr))
            if expected_type is bool:
                val = val.lower() in ("true", "1", "yes")
            setattr(section_cfg, attr, val)


def _validate_config(cfg: AppConfig) -> List[str]:
    """校验配置的合法性，返回警告列表"""
    warnings = []

    # API Key 校验
    if not cfg.openai.api_key or cfg.openai.api_key == "sk-your-api-key":
        warnings.append("⚠️  openai.api_key 未配置或仍为默认值，API 调用将失败")
    elif len(cfg.openai.api_key) < 10:
        warnings.append("⚠️  openai.api_key 过短，可能无效")

    # Base URL 校验
    if cfg.openai.base_url:
        from urllib.parse import urlparse
        parsed = urlparse(cfg.openai.base_url)
        if parsed.scheme not in ("http", "https"):
            warnings.append(f"⚠️  openai.base_url 协议无效: {cfg.openai.base_url}")

    # TLS 校验开关
    if not cfg.openai.verify_ssl:
        warnings.append(
            "⚠️  openai.verify_ssl 已关闭，API 流量不校验 TLS 证书（仅建议用于自签名内网端点）"
        )

    # max_tokens 合理性
    if cfg.openai.max_tokens < 100:
        warnings.append(f"⚠️  openai.max_tokens 过小 ({cfg.openai.max_tokens})，可能导致响应截断")
    if cfg.openai.max_tokens > 128000:
        warnings.append(f"⚠️  openai.max_tokens 过大 ({cfg.openai.max_tokens})，可能超模型限制")

    # temperature 范围
    if not (0.0 <= cfg.openai.temperature <= 2.0):
        warnings.append(f"⚠️  openai.temperature 超出范围 [0, 2]: {cfg.openai.temperature}")

    # max_history_turns
    if cfg.conversation.max_history_turns < 1:
        warnings.append(f"⚠️  conversation.max_history_turns 无效: {cfg.conversation.max_history_turns}")
    elif cfg.conversation.max_history_turns > 500:
        warnings.append(f"⚠️  conversation.max_history_turns 过大 ({cfg.conversation.max_history_turns})")

    # max_retries
    if cfg.agent.max_retries < 0:
        warnings.append(f"⚠️  agent.max_retries 无效: {cfg.agent.max_retries}")
    elif cfg.agent.max_retries > 10:
        warnings.append(f"⚠️  agent.max_retries 过大 ({cfg.agent.max_retries})")

    # request_timeout
    if cfg.agent.request_timeout < 5:
        warnings.append(f"⚠️  agent.request_timeout 过短 ({cfg.agent.request_timeout}s)")

    return warnings


def load_config(config_path: Optional[str] = None) -> AppConfig:
    """
    加载配置，优先级：环境变量 > 配置文件 > 默认值
    """
    cfg = AppConfig()

    if config_path:
        p = Path(config_path)
        if p.exists():
            try:
                with open(p, "r", encoding="utf-8") as f:
                    data = json.load(f)
                cfg = AppConfig.from_dict(data)
            except Exception:
                pass
    else:
        # 首次运行时生成 config.json
        _ensure_config_file()
        # 尝试从默认配置路径加载
        file_data = _load_config_file()
        if file_data:
            cfg = AppConfig.from_dict(file_data)

    # 环境变量覆盖
    _apply_env_overrides(cfg)

    # 配置合法性校验
    import logging
    log = logging.getLogger(__name__)
    for w in _validate_config(cfg):
        log.warning(w)

    return cfg


def save_config(cfg: AppConfig, path: Optional[str] = None) -> None:
    """保存配置到文件"""
    p = Path(path) if path else CONFIG_FILE
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(cfg.to_dict(), f, indent=2, ensure_ascii=False)
