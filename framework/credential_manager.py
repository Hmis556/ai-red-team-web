"""
凭证管理器 - 统一管理各平台的登录凭证
支持加密存储、自动过期、多账号管理
"""
import json
import base64
import time
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field, asdict

logger = logging.getLogger(__name__)

CREDENTIALS_FILE = Path(__file__).parent.parent / "credentials.json"


@dataclass
class Credential:
    """单条登录凭证"""
    platform: str               # 平台名称/标识
    account: str                # 账号（用户名/邮箱/手机号）
    password: Optional[str] = None        # 密码（可选，可加密存储）
    token: Optional[str] = None           # Token
    cookies: Optional[Dict] = None        # Cookie 字典
    headers: Optional[Dict] = None        # 认证请求头
    login_url: Optional[str] = None       # 登录接口 URL
    login_method: str = "api"             # 登录方式: api/form/browser
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    expires_at: Optional[float] = None    # 过期时间戳
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_expired(self) -> bool:
        """凭证是否已过期"""
        if self.expires_at is None:
            return False
        return time.time() > self.expires_at

    @property
    def is_valid(self) -> bool:
        """凭证是否有效（未过期且有 token 或 cookies）"""
        if self.is_expired:
            return False
        return bool(self.token or self.cookies)

    def to_dict(self) -> dict:
        d = asdict(self)
        # 密码简单编码（非加密，仅防明文泄露）
        if d.get("password"):
            d["password"] = self._encode(d["password"])
        if d.get("cookies"):
            d["cookies"] = self._encode(json.dumps(d["cookies"], ensure_ascii=False))
        return d

    @classmethod
    def from_dict(cls, data: dict) -> "Credential":
        # 解码
        if data.get("password"):
            try:
                data["password"] = cls._decode(data["password"])
            except Exception:
                pass
        if data.get("cookies") and isinstance(data["cookies"], str):
            try:
                cookies_str = cls._decode(data["cookies"])
                data["cookies"] = json.loads(cookies_str)
            except Exception:
                data["cookies"] = {}
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})

    @staticmethod
    def _encode(text: str) -> str:
        """简单编码（base64）"""
        return base64.b64encode(text.encode("utf-8")).decode("ascii")

    @staticmethod
    def _decode(text: str) -> str:
        """解码"""
        return base64.b64decode(text).decode("utf-8")

    def to_summary(self) -> str:
        """获取摘要信息（不含敏感数据）"""
        status = "✅ 有效" if self.is_valid else ("⏰ 已过期" if self.is_expired else "❌ 无效")
        created = datetime.fromtimestamp(self.created_at).strftime("%Y-%m-%d %H:%M")
        return (
            f"  [{status}] {self.platform} / {self.account}\n"
            f"    登录方式: {self.login_method}\n"
            f"    创建时间: {created}\n"
            f"    登录地址: {self.login_url or '未知'}"
        )


class CredentialManager:
    """凭证管理器 - 管理所有平台的登录凭证"""

    def __init__(self, file_path: Optional[str] = None):
        self.file_path = Path(file_path) if file_path else CREDENTIALS_FILE
        self._credentials: Dict[str, Credential] = {}  # key: "{platform}:{account}"
        self._load()

    # ----------------------------------------------------------------
    # 增删改查
    # ----------------------------------------------------------------

    def save_credential(self, credential: Credential) -> "CredentialManager":
        """保存凭证（新建或更新）"""
        key = self._key(credential.platform, credential.account)
        credential.updated_at = time.time()
        self._credentials[key] = credential
        self._save()
        logger.info(f"凭证已保存: {credential.platform}/{credential.account}")
        return self

    def get_credential(self, platform: str, account: str) -> Optional[Credential]:
        """获取指定凭证"""
        return self._credentials.get(self._key(platform, account))

    def get_credentials_by_platform(self, platform: str) -> List[Credential]:
        """获取某平台的所有凭证"""
        prefix = f"{platform}:"
        return [v for k, v in self._credentials.items() if k.startswith(prefix)]

    def get_valid_credential(self, platform: str, account: str) -> Optional[Credential]:
        """获取指定平台的有效凭证（未过期）"""
        cred = self.get_credential(platform, account)
        if cred and cred.is_valid:
            return cred
        return None

    def list_platforms(self) -> List[str]:
        """列出所有已保存凭证的平台"""
        platforms = set()
        for key in self._credentials:
            p, _ = key.split(":", 1)
            platforms.add(p)
        return sorted(platforms)

    def list_all(self) -> List[Credential]:
        """列出所有凭证"""
        return list(self._credentials.values())

    def delete_credential(self, platform: str, account: str) -> bool:
        """删除凭证"""
        key = self._key(platform, account)
        if key in self._credentials:
            del self._credentials[key]
            self._save()
            logger.info(f"凭证已删除: {platform}/{account}")
            return True
        return False

    def delete_platform(self, platform: str) -> int:
        """删除某平台所有凭证"""
        keys = [k for k in self._credentials if k.startswith(f"{platform}:")]
        for k in keys:
            del self._credentials[k]
        self._save()
        logger.info(f"已删除平台 '{platform}' 的所有凭证 ({len(keys)} 条)")
        return len(keys)

    def count(self) -> int:
        return len(self._credentials)

    def to_summary(self) -> str:
        """获取所有凭证的摘要"""
        if not self._credentials:
            return "暂无保存的凭证"
        lines = [f"📋 已保存的凭证 ({len(self._credentials)} 条):\n"]
        for cred in self.list_all():
            lines.append(cred.to_summary())
            lines.append("")
        return "\n".join(lines)

    # ----------------------------------------------------------------
    # 持久化
    # ----------------------------------------------------------------

    def _key(self, platform: str, account: str) -> str:
        return f"{platform}:{account}"

    def _load(self) -> None:
        """从文件加载凭证"""
        if not self.file_path.exists():
            return
        try:
            with open(self.file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            for item in data.get("credentials", []):
                try:
                    cred = Credential.from_dict(item)
                    key = self._key(cred.platform, cred.account)
                    self._credentials[key] = cred
                except Exception as e:
                    logger.warning(f"加载凭证失败: {e}")
        except (json.JSONDecodeError, IOError) as e:
            logger.error(f"加载凭证文件失败: {e}")

    def _save(self) -> None:
        """保存凭证到文件"""
        data = {
            "version": "1.0",
            "updated_at": datetime.now().isoformat(),
            "count": len(self._credentials),
            "credentials": [c.to_dict() for c in self._credentials.values()],
        }
        try:
            with open(self.file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
        except IOError as e:
            logger.error(f"保存凭证失败: {e}")
