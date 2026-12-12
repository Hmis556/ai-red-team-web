"""
SRC Hunter 工作流状态持久化 - 使用 SQLite 存储
支持 session_id + target 复合键隔离不同会话的工作流状态
"""
import json
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any


class SrcHunterSession:
    """SRC Hunter 工作流状态管理器"""

    # 5阶段定义
    PHASES = ["intake", "recon", "enum", "hunt", "report"]

    def __init__(self, db_path: str = "workspace/src_hunter_sessions.db"):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._init_db()

    def _get_conn(self) -> sqlite3.Connection:
        """获取线程本地的数据库连接"""
        if not hasattr(self._local, 'conn') or self._local.conn is None:
            self._local.conn = sqlite3.connect(
                str(self.db_path),
                check_same_thread=False
            )
            self._local.conn.row_factory = sqlite3.Row
        return self._local.conn

    def _init_db(self) -> None:
        """初始化数据库表结构"""
        conn = self._get_conn()
        conn.execute("""
            CREATE TABLE IF NOT EXISTS workflow_state (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                target TEXT NOT NULL,
                phase TEXT NOT NULL DEFAULT 'intake',
                in_scope TEXT DEFAULT '[]',
                out_of_scope TEXT DEFAULT '[]',
                rules TEXT DEFAULT '{}',
                timebox TEXT DEFAULT '',
                recon_assets TEXT DEFAULT '{}',
                enum_matrix TEXT DEFAULT '[]',
                findings TEXT DEFAULT '[]',
                report TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(session_id, target)
            )
        """)
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_session_target 
            ON workflow_state(session_id, target)
        """)
        conn.commit()

    def get_or_create(self, session_id: str, target: str) -> Dict[str, Any]:
        """获取或创建工作流状态"""
        conn = self._get_conn()
        now = datetime.now().isoformat()
        
        # 尝试获取现有记录
        row = conn.execute(
            "SELECT * FROM workflow_state WHERE session_id = ? AND target = ?",
            (session_id, target)
        ).fetchone()
        
        if row:
            return dict(row)
        
        # 创建新记录
        conn.execute(
            """INSERT INTO workflow_state 
               (session_id, target, phase, created_at, updated_at) 
               VALUES (?, ?, 'intake', ?, ?)""",
            (session_id, target, now, now)
        )
        conn.commit()
        
        row = conn.execute(
            "SELECT * FROM workflow_state WHERE session_id = ? AND target = ?",
            (session_id, target)
        ).fetchone()
        return dict(row)

    def update_phase(self, session_id: str, target: str, phase: str) -> bool:
        """更新工作流阶段"""
        if phase not in self.PHASES:
            return False
        
        conn = self._get_conn()
        now = datetime.now().isoformat()
        conn.execute(
            "UPDATE workflow_state SET phase = ?, updated_at = ? WHERE session_id = ? AND target = ?",
            (phase, now, session_id, target)
        )
        conn.commit()
        return conn.total_changes > 0

    def update_intake(self, session_id: str, target: str,
                      in_scope: List[str] = None,
                      out_of_scope: List[str] = None,
                      rules: Dict = None,
                      timebox: str = None) -> bool:
        """更新 Phase 1 intake 信息"""
        conn = self._get_conn()
        now = datetime.now().isoformat()
        
        updates = ["updated_at = ?"]
        params = [now]
        
        if in_scope is not None:
            updates.append("in_scope = ?")
            params.append(json.dumps(in_scope, ensure_ascii=False))
        if out_of_scope is not None:
            updates.append("out_of_scope = ?")
            params.append(json.dumps(out_of_scope, ensure_ascii=False))
        if rules is not None:
            updates.append("rules = ?")
            params.append(json.dumps(rules, ensure_ascii=False))
        if timebox is not None:
            updates.append("timebox = ?")
            params.append(timebox)
        
        params.extend([session_id, target])
        sql = f"UPDATE workflow_state SET {', '.join(updates)} WHERE session_id = ? AND target = ?"
        conn.execute(sql, params)
        conn.commit()
        return conn.total_changes > 0

    def update_recon(self, session_id: str, target: str, assets: Dict) -> bool:
        """更新 Phase 2 recon 资产信息"""
        conn = self._get_conn()
        now = datetime.now().isoformat()
        conn.execute(
            "UPDATE workflow_state SET recon_assets = ?, updated_at = ? WHERE session_id = ? AND target = ?",
            (json.dumps(assets, ensure_ascii=False), now, session_id, target)
        )
        conn.commit()
        return conn.total_changes > 0

    def update_enum(self, session_id: str, target: str, matrix: List[Dict]) -> bool:
        """更新 Phase 3 enum 资产矩阵"""
        conn = self._get_conn()
        now = datetime.now().isoformat()
        conn.execute(
            "UPDATE workflow_state SET enum_matrix = ?, updated_at = ? WHERE session_id = ? AND target = ?",
            (json.dumps(matrix, ensure_ascii=False), now, session_id, target)
        )
        conn.commit()
        return conn.total_changes > 0

    def add_finding(self, session_id: str, target: str, finding: Dict) -> bool:
        """添加 Phase 4 漏洞发现"""
        conn = self._get_conn()
        now = datetime.now().isoformat()
        
        # 获取现有findings
        row = conn.execute(
            "SELECT findings FROM workflow_state WHERE session_id = ? AND target = ?",
            (session_id, target)
        ).fetchone()
        
        if not row:
            return False
        
        findings = json.loads(row['findings']) if row['findings'] else []
        finding['timestamp'] = now
        findings.append(finding)
        
        conn.execute(
            "UPDATE workflow_state SET findings = ?, updated_at = ? WHERE session_id = ? AND target = ?",
            (json.dumps(findings, ensure_ascii=False), now, session_id, target)
        )
        conn.commit()
        return True

    def update_report(self, session_id: str, target: str, report: str) -> bool:
        """更新 Phase 5 报告内容"""
        conn = self._get_conn()
        now = datetime.now().isoformat()
        conn.execute(
            "UPDATE workflow_state SET report = ?, updated_at = ? WHERE session_id = ? AND target = ?",
            (report, now, session_id, target)
        )
        conn.commit()
        return conn.total_changes > 0

    def get_state(self, session_id: str, target: str) -> Optional[Dict[str, Any]]:
        """获取完整工作流状态"""
        conn = self._get_conn()
        row = conn.execute(
            "SELECT * FROM workflow_state WHERE session_id = ? AND target = ?",
            (session_id, target)
        ).fetchone()
        
        if not row:
            return None
        
        state = dict(row)
        # 解析JSON字段
        for key in ['in_scope', 'out_of_scope', 'rules', 'recon_assets', 'enum_matrix', 'findings']:
            if state.get(key):
                try:
                    state[key] = json.loads(state[key])
                except (json.JSONDecodeError, TypeError):
                    pass
        return state

    def list_targets(self, session_id: str) -> List[Dict[str, Any]]:
        """列出指定会话的所有目标"""
        conn = self._get_conn()
        rows = conn.execute(
            "SELECT target, phase, updated_at FROM workflow_state WHERE session_id = ? ORDER BY updated_at DESC",
            (session_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def delete_state(self, session_id: str, target: str) -> bool:
        """删除工作流状态"""
        conn = self._get_conn()
        conn.execute(
            "DELETE FROM workflow_state WHERE session_id = ? AND target = ?",
            (session_id, target)
        )
        conn.commit()
        return conn.total_changes > 0

    def get_checkpoint_status(self, session_id: str, target: str) -> Dict[str, bool]:
        """获取当前阶段的checkpoint完成状态"""
        state = self.get_state(session_id, target)
        if not state:
            return {"in_scope": False, "out_of_scope": False, "rules": False, "timebox": False}
        
        in_scope = state.get('in_scope', [])
        out_of_scope = state.get('out_of_scope', [])
        rules = state.get('rules', {})
        timebox = state.get('timebox', '')
        
        return {
            "in_scope": bool(in_scope and len(in_scope) > 0),
            "out_of_scope": bool(out_of_scope and len(out_of_scope) > 0),
            "rules": bool(rules and len(rules) > 0),
            "timebox": bool(timebox)
        }

    def can_advance_phase(self, session_id: str, target: str) -> bool:
        """检查是否可以进入下一阶段（当前阶段checkpoint全过）"""
        state = self.get_state(session_id, target)
        if not state:
            return False
        
        phase = state.get('phase', 'intake')
        
        if phase == "intake":
            checkpoints = self.get_checkpoint_status(session_id, target)
            return all(checkpoints.values())
        elif phase == "recon":
            assets = state.get('recon_assets', {})
            return bool(assets and len(assets) > 0)
        elif phase == "enum":
            matrix = state.get('enum_matrix', [])
            return bool(matrix and len(matrix) > 0)
        elif phase == "hunt":
            findings = state.get('findings', [])
            return bool(findings and len(findings) > 0)
        elif phase == "report":
            report = state.get('report', '')
            return bool(report)
        
        return False
