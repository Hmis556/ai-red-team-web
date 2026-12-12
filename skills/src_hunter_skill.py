"""
SRC Hunter Skill - 实战 SRC/众测/Bug bounty 漏洞挖掘工作流
集成 src-hunter 的 5 阶段方法论和知识库到 ai-red-team-web 智能体
"""
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from framework.skill_base import BaseSkill, SkillResult
from framework import context as session_context
from skills.src_hunter_session import SrcHunterSession


class SrcHunterSkill(BaseSkill):
    """
    SRC Hunter 漏洞挖掘工作流技能
    5阶段: intake → recon → enum → hunt → report
    19类攻击 playbook + 305个payload + 2887份H1案例
    """
    name = "src_hunter"
    description = (
        "SRC/众测/Bug bounty 漏洞挖掘工作流。"
        "支持5阶段方法论（intake/recon/enum/hunt/report）、"
        "19类攻击playbook查询（SQLi/XSS/RCE/SSRF/IDOR等）、"
        "WAF绕过、国产组件指纹识别。"
        "触发词：src挖洞/bug bounty/众测/WAF绕过/如何挖某个目标"
    )
    version = "1.0.0"
    author = "ai-red-team-web"

    # 触发关键词
    TRIGGER_KEYWORDS = [
        "src挖洞", "src漏洞挖掘", "bug bounty", "众测", "hackerone",
        "漏洞赏金", "src", "如何挖", "怎么测", "怎么打",
        "waf绕过", "任意账号", "任意修改", "密码重置", "未授权访问",
        "默认凭据", "渗透测试"
    ]

    # playbook 映射表
    PLAYBOOK_MAP = {
        "sqli": "playbooks/sqli.md",
        "xss": "playbooks/xss/00-index.md",
        "rce": "playbooks/rce/00-index.md",
        "ssrf": "playbooks/ssrf-cache-host/00-index.md",
        "idor": "playbooks/arbitrary-x-authz.md",
        "csrf": "playbooks/logic-flaws/00-index.md",
        "logic": "playbooks/logic-flaws/00-index.md",
        "unauth": "playbooks/unauth-access.md",
        "info": "playbooks/info-disclosure.md",
        "disclosure": "playbooks/info-disclosure.md",
        "path": "playbooks/path-traversal/00-index.md",
        "traversal": "playbooks/path-traversal/00-index.md",
        "lfi": "playbooks/path-traversal/00-index.md",
        "upload": "playbooks/file-upload/00-index.md",
        "ssti": "playbooks/rce/00-index.md",
        "xxe": "playbooks/rce/00-index.md",
        "deserial": "playbooks/rce/00-index.md",
        "oauth": "playbooks/oauth-saml-jwt/00-index.md",
        "jwt": "playbooks/oauth-saml-jwt/00-index.md",
        "saml": "playbooks/oauth-saml-jwt/00-index.md",
        "api": "playbooks/api-rest/00-index.md",
        "rest": "playbooks/api-rest/00-index.md",
        "graphql": "playbooks/graphql.md",
        "smuggle": "playbooks/http-smuggling.md",
        "race": "playbooks/race-conditions.md",
        "dos": "playbooks/dos.md",
        "mobile": "playbooks/mobile.md",
        "android": "playbooks/mobile.md",
        "ios": "playbooks/mobile.md",
        "llm": "playbooks/llm-prompt-injection/00-index.md",
        "prompt": "playbooks/llm-prompt-injection/00-index.md",
        "intranet": "playbooks/intranet-postexp/00-index.md",
        "postexp": "playbooks/intranet-postexp/00-index.md",
    }

    def __init__(self):
        super().__init__()
        self._references_path = None
        self._session_mgr = None

    @property
    def references_path(self) -> Path:
        """获取参考资料路径"""
        if self._references_path is None:
            # 尝试从配置加载，默认使用相对路径
            base = Path(__file__).parent
            self._references_path = base / "lib" / "src_hunter_references"
            if not self._references_path.exists():
                # 备用路径
                self._references_path = base.parent / "src-hunter" / "references"
        return self._references_path

    @property
    def session_mgr(self) -> SrcHunterSession:
        """获取会话管理器（延迟初始化）"""
        if self._session_mgr is None:
            db_path = Path("workspace") / "src_hunter_sessions.db"
            self._session_mgr = SrcHunterSession(str(db_path))
        return self._session_mgr

    def get_openai_tool_definition(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": (
                    "SRC/众测/Bug bounty 漏洞挖掘工作流。"
                    "功能：1) 启动/管理工作流（intake→recon→enum→hunt→report）；"
                    "2) 查询playbook和payload（SQLi/XSS/RCE/SSRF/IDOR等19类）；"
                    "3) 查询WAF绕过技巧、国产组件指纹、默认凭据；"
                    "4) 查询HackerOne真实案例。"
                    "当用户提到'src挖洞/bug bounty/众测/如何挖/怎么测/WAF绕过'时调用此技能。"
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
                                "start_workflow",       # 启动工作流（Phase 1 intake）
                                "update_intake",        # 更新intake信息
                                "update_recon",         # 更新recon资产信息
                                "advance_phase",        # 进入下一阶段
                                "get_status",           # 获取当前状态
                                "query_playbook",       # 查询playbook
                                "query_payload",        # 查询特定payload
                                "query_bypass",         # 查询WAF绕过
                                "query_fingerprint",    # 查询组件指纹
                                "query_credentials",    # 查询默认凭据
                                "query_h1_case",        # 查询H1案例
                                "list_playbooks",       # 列出所有playbook
                            ],
                            "description": "操作类型"
                        },
                        "target": {
                            "type": "string",
                            "description": "目标URL或域名（start_workflow/update_intake/update_recon时必填）"
                        },
                        "phase": {
                            "type": "string",
                            "enum": ["intake", "recon", "enum", "hunt", "report"],
                            "description": "工作流阶段（advance_phase时可指定目标阶段）"
                        },
                        "playbook": {
                            "type": "string",
                            "description": (
                                "playbook类型，可选值：sqli/xss/rce/ssrf/idor/csrf/logic/unauth/"
                                "info/disclosure/path/traversal/lfi/upload/ssti/xxe/deserial/"
                                "oauth/jwt/saml/api/rest/graphql/smuggle/race/dos/mobile/"
                                "android/ios/llm/prompt/intranet/postexp"
                            )
                        },
                        "in_scope": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "可测域名/IP段/endpoint列表（update_intake时使用）"
                        },
                        "out_of_scope": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "禁测项列表（update_intake时使用）"
                        },
                        "rules": {
                            "type": "object",
                            "description": "规则信息：payout/disclosure_window/safe_harbor/test_header等"
                        },
                        "timebox": {
                            "type": "string",
                            "description": "时间盒：6h/单日/HVV/月度"
                        },
                        "assets": {
                            "type": "object",
                            "description": "资产信息JSON（update_recon时使用），包含subdomains/ports/services/technologies"
                        },
                        "subdomains": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "子域名列表（update_recon时使用）"
                        },
                        "ports": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "开放端口列表（update_recon时使用）"
                        },
                        "services": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "服务列表（update_recon时使用）"
                        },
                        "technologies": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "技术栈列表（update_recon时使用）"
                        },
                        "query": {
                            "type": "string",
                            "description": "查询关键词（query_payload/query_bypass/query_h1_case时使用）"
                        },
                        "vuln_type": {
                            "type": "string",
                            "description": "漏洞类型（query_payload时使用，如sqli/xss/rce等）"
                        }
                    },
                    "required": ["action"]
                }
            }
        }

    async def execute(self, **kwargs) -> SkillResult:
        """执行技能"""
        action = kwargs.get("action", "")
        
        try:
            if action == "start_workflow":
                return self._start_workflow(kwargs)
            elif action == "update_intake":
                return self._update_intake(kwargs)
            elif action == "update_recon":
                return self._update_recon(kwargs)
            elif action == "advance_phase":
                return self._advance_phase(kwargs)
            elif action == "get_status":
                return self._get_status(kwargs)
            elif action == "query_playbook":
                return self._query_playbook(kwargs)
            elif action == "query_payload":
                return self._query_payload(kwargs)
            elif action == "query_bypass":
                return self._query_bypass(kwargs)
            elif action == "query_fingerprint":
                return self._query_fingerprint(kwargs)
            elif action == "query_credentials":
                return self._query_credentials(kwargs)
            elif action == "query_h1_case":
                return self._query_h1_case(kwargs)
            elif action == "list_playbooks":
                return self._list_playbooks()
            else:
                return SkillResult.fail(f"未知操作: {action}")
        except Exception as e:
            return SkillResult.fail(f"SRC Hunter 执行失败: {type(e).__name__}: {e}")

    def _get_session_id(self) -> str:
        """获取当前会话ID"""
        sid = session_context.get_session_id()
        if not sid:
            from datetime import datetime
            sid = datetime.now().strftime("%Y%m%d_%H%M%S")
        return sid

    # ----------------------------------------------------------------
    # 工作流操作
    # ----------------------------------------------------------------

    def _start_workflow(self, kwargs: Dict) -> SkillResult:
        """启动工作流（Phase 1 intake）"""
        target = kwargs.get("target", "")
        if not target:
            return SkillResult.fail("启动工作流需要提供 target 参数")
        
        # 标准化target
        target = target.strip()
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        
        session_id = self._get_session_id()
        state = self.session_mgr.get_or_create(session_id, target)
        
        # 返回Phase 1 checkpoint要求
        checkpoint = self.session_mgr.get_checkpoint_status(session_id, target)
        
        lines = [
            "=" * 60,
            "  SRC Hunter 工作流已启动 - Phase 1: Intake (接单)",
            "=" * 60,
            f"  目标: {target}",
            f"  会话: {session_id}",
            "",
            "  ## Phase 1 Checkpoint (四项缺一不进 Phase 2)",
            "",
            f"  [{'x' if checkpoint['in_scope'] else ' '}] In-scope: 可测域名/IP段/app/endpoint",
            f"  [{'x' if checkpoint['out_of_scope'] else ' '}] Out-of-scope: 禁测项",
            f"  [{'x' if checkpoint['rules'] else ' '}] 规则: payout/disclosure/safe-harbor/test_header",
            f"  [{'x' if checkpoint['timebox'] else ' '}] 时间盒: 6h/单日/HVV/月度",
            "",
            "  请提供以上信息，使用 update_intake 操作更新。",
            "  示例: update_intake(target='xxx', in_scope=['*.example.com'], timebox='6h')",
            "",
            "  输入 'skip' 跳过某项（不推荐）。",
            "=" * 60,
        ]
        
        return SkillResult.ok("\n".join(lines))

    def _update_intake(self, kwargs: Dict) -> SkillResult:
        """更新 Phase 1 intake 信息"""
        target = kwargs.get("target", "")
        if not target:
            return SkillResult.fail("需要提供 target 参数")
        
        session_id = self._get_session_id()
        
        in_scope = kwargs.get("in_scope")
        out_of_scope = kwargs.get("out_of_scope")
        rules = kwargs.get("rules")
        timebox = kwargs.get("timebox")
        
        self.session_mgr.update_intake(
            session_id, target,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            rules=rules,
            timebox=timebox
        )
        
        checkpoint = self.session_mgr.get_checkpoint_status(session_id, target)
        all_done = all(checkpoint.values())
        
        lines = [
            "  Intake 信息已更新:",
            f"  [{'x' if checkpoint['in_scope'] else ' '}] In-scope",
            f"  [{'x' if checkpoint['out_of_scope'] else ' '}] Out-of-scope",
            f"  [{'x' if checkpoint['rules'] else ' '}] 规则",
            f"  [{'x' if checkpoint['timebox'] else ' '}] 时间盒",
        ]
        
        if all_done:
            lines.append("")
            lines.append("  ✅ Phase 1 checkpoint 全部完成！")
            lines.append("  使用 advance_phase(target='...') 进入 Phase 2 Recon")
        else:
            lines.append("")
            lines.append("  ⚠️ 还有未完成的 checkpoint，请补充信息。")
        
        return SkillResult.ok("\n".join(lines))

    def _update_recon(self, kwargs: Dict) -> SkillResult:
        """更新 Phase 2 recon 资产信息"""
        target = kwargs.get("target", "")
        if not target:
            return SkillResult.fail("需要提供 target 参数")
        
        session_id = self._get_session_id()
        
        # 检查工作流是否存在
        state = self.session_mgr.get_state(session_id, target)
        if not state:
            return SkillResult.fail(f"未找到目标 {target} 的工作流，请先使用 start_workflow 启动")
        
        # 检查当前阶段是否为 recon
        current_phase = state.get("phase", "intake")
        if current_phase != "recon":
            return SkillResult.fail(f"当前阶段是 {current_phase}，只能在 recon 阶段更新资产信息")
        
        # 获取资产信息
        assets = kwargs.get("assets", {})
        if not assets:
            # 如果没有提供 assets，尝试从参数构建
            subdomains = kwargs.get("subdomains", [])
            ports = kwargs.get("ports", [])
            services = kwargs.get("services", [])
            technologies = kwargs.get("technologies", [])
            
            assets = {
                "subdomains": subdomains,
                "ports": ports,
                "services": services,
                "technologies": technologies
            }
        
        # 更新 recon_assets
        self.session_mgr.update_recon(session_id, target, assets)
        
        # 统计信息
        subdomain_count = len(assets.get("subdomains", []))
        port_count = len(assets.get("ports", []))
        tech_count = len(assets.get("technologies", []))
        
        lines = [
            "  Recon 资产信息已更新:",
            f"  - 子域名: {subdomain_count} 个",
            f"  - 端口: {port_count} 个",
            f"  - 技术栈: {tech_count} 个",
            "",
            "  ✅ Phase 2 checkpoint 完成！",
            "  使用 advance_phase(target='...') 进入 Phase 3 Enum"
        ]
        
        return SkillResult.ok("\n".join(lines))

    def _advance_phase(self, kwargs: Dict) -> SkillResult:
        """进入下一阶段"""
        target = kwargs.get("target", "")
        if not target:
            return SkillResult.fail("需要提供 target 参数")
        
        session_id = self._get_session_id()
        state = self.session_mgr.get_state(session_id, target)
        
        if not state:
            return SkillResult.fail(f"未找到目标 {target} 的工作流，请先使用 start_workflow 启动")
        
        current_phase = state.get("phase", "intake")
        
        # 检查是否可以进入下一阶段
        if not self.session_mgr.can_advance_phase(session_id, target):
            return SkillResult.fail(
                f"当前阶段 {current_phase} 的 checkpoint 未完成，无法进入下一阶段"
            )
        
        # 确定下一阶段
        target_phase = kwargs.get("phase")
        if target_phase:
            if target_phase not in SrcHunterSession.PHASES:
                return SkillResult.fail(f"无效的阶段: {target_phase}")
            target_idx = SrcHunterSession.PHASES.index(target_phase)
            current_idx = SrcHunterSession.PHASES.index(current_phase)
            if target_idx < current_idx:
                return SkillResult.fail(f"不能回退到之前的阶段 {target_phase}")
        else:
            current_idx = SrcHunterSession.PHASES.index(current_phase)
            if current_idx >= len(SrcHunterSession.PHASES) - 1:
                return SkillResult.fail("已经是最后阶段（report）")
            target_phase = SrcHunterSession.PHASES[current_idx + 1]
        
        self.session_mgr.update_phase(session_id, target, target_phase)
        
        # 生成阶段指引
        guide = self._generate_phase_guide(target_phase, state)
        
        lines = [
            f"  ✅ 已进入 Phase {SrcHunterSession.PHASES.index(target_phase) + 1}: {target_phase.upper()}",
            "",
            guide,
        ]
        
        return SkillResult.ok("\n".join(lines))

    def _generate_phase_guide(self, phase: str, state: Dict) -> str:
        """生成阶段指引"""
        if phase == "recon":
            return (
                "  ## Phase 2: Recon (被动侦察)\n"
                "  禁止任何主动发包！仅使用被动信息收集：\n"
                "  - CT日志 (crt.sh / Censys)\n"
                "  - Wayback / CommonCrawl 历史快照\n"
                "  - GitHub dorks\n"
                "  - FOFA / Shodan favicon hash\n"
                "  - SecurityTrails / DNS历史\n"
                "  - ASN / IP段\n"
                "\n"
                "  使用 info_gather_v2 技能进行被动信息收集。"
            )
        elif phase == "enum":
            return (
                "  ## Phase 3: Enum (主动探测)\n"
                "  输出活资产矩阵：域 → 端口 → 服务 → 指纹 → JS endpoint\n"
                "\n"
                "  命中以下信号时查询对应资料：\n"
                "  - 国产OA (weaver/seeyon/tongda/landray/yongyou/kingdee) → query_fingerprint\n"
                "  - 银行/支付 → 查询 industry/banking-finance.md\n"
                "  - 运营商/BOSS → 查询 industry/telecom-isp.md\n"
                "\n"
                "  使用 asset_scanner 技能进行主动探测。"
            )
        elif phase == "hunt":
            return (
                "  ## Phase 4: Hunt (漏洞探测)\n"
                "  强制流程（每个候选目标走一遍）：\n"
                "  1. 看目标信号，选择 playbook\n"
                "  2. 查询 playbook（query_playbook）\n"
                "  3. 按 playbook 的参数频率表挑入口\n"
                "  4. 按 playbook 的 payload 库探测\n"
                "  5. 被 WAF 拦 → 查询 bypass（query_bypass）\n"
                "  6. 命中后保存 HTTP 包/截图\n"
                "\n"
                "  使用 list_playbooks 查看所有可用 playbook。"
            )
        elif phase == "report":
            return (
                "  ## Phase 5: Report (提交)\n"
                "  1. 检查合规红线\n"
                "  2. 三段式输出：\n"
                "     - 标题: ≤80字，精确到endpoint+漏洞类型\n"
                "     - 重现步骤: 每步可执行，带HTTP包/curl/截图\n"
                "     - 影响+修复建议: CVSS 4.0 vector + 业务影响\n"
                "\n"
                "  使用 query_h1_case 查询类似案例参考。"
            )
        return ""

    def _get_status(self, kwargs: Dict) -> SkillResult:
        """获取当前工作流状态"""
        target = kwargs.get("target", "")
        session_id = self._get_session_id()
        
        if target:
            state = self.session_mgr.get_state(session_id, target)
            if not state:
                return SkillResult.fail(f"未找到目标 {target} 的工作流")
            
            checkpoint = self.session_mgr.get_checkpoint_status(session_id, target)
            
            lines = [
                "=" * 60,
                "  SRC Hunter 工作流状态",
                "=" * 60,
                f"  目标: {state['target']}",
                f"  阶段: Phase {SrcHunterSession.PHASES.index(state['phase']) + 1} - {state['phase'].upper()}",
                f"  创建时间: {state['created_at']}",
                f"  更新时间: {state['updated_at']}",
                "",
                "  ## Intake Checkpoint",
                f"  [{'x' if checkpoint['in_scope'] else ' '}] In-scope",
                f"  [{'x' if checkpoint['out_of_scope'] else ' '}] Out-of-scope",
                f"  [{'x' if checkpoint['rules'] else ' '}] 规则",
                f"  [{'x' if checkpoint['timebox'] else ' '}] 时间盒",
            ]
            
            # 显示in_scope列表
            in_scope = state.get('in_scope', [])
            if in_scope and isinstance(in_scope, list):
                lines.append("")
                lines.append("  ## In-scope 资产")
                for item in in_scope[:10]:
                    lines.append(f"    - {item}")
                if len(in_scope) > 10:
                    lines.append(f"    ... 还有 {len(in_scope) - 10} 项")
            
            # 显示findings
            findings = state.get('findings', [])
            if findings and isinstance(findings, list):
                lines.append("")
                lines.append(f"  ## 漏洞发现 ({len(findings)} 个)")
                for f in findings[:5]:
                    lines.append(f"    - [{f.get('severity', '?')}] {f.get('title', '未命名')}")
                if len(findings) > 5:
                    lines.append(f"    ... 还有 {len(findings) - 5} 个")
            
            lines.append("=" * 60)
            return SkillResult.ok("\n".join(lines))
        
        # 列出所有目标
        targets = self.session_mgr.list_targets(session_id)
        if not targets:
            return SkillResult.ok("当前会话没有活跃的工作流。使用 start_workflow 启动。")
        
        lines = [
            "=" * 60,
            f"  SRC Hunter 工作流列表 (会话: {session_id})",
            "=" * 60,
        ]
        for t in targets:
            phase_idx = SrcHunterSession.PHASES.index(t['phase']) + 1 if t['phase'] in SrcHunterSession.PHASES else '?'
            lines.append(f"  - {t['target']} | Phase {phase_idx} ({t['phase']}) | 更新: {t['updated_at']}")
        
        lines.append("=" * 60)
        return SkillResult.ok("\n".join(lines))

    # ----------------------------------------------------------------
    # Playbook / Payload 查询
    # ----------------------------------------------------------------

    def _query_playbook(self, kwargs: Dict) -> SkillResult:
        """查询 playbook 内容"""
        playbook = kwargs.get("playbook", "")
        if not playbook:
            return SkillResult.fail("需要提供 playbook 参数，如 sqli/xss/rce 等。使用 list_playbooks 查看所有可用。")
        
        playbook_lower = playbook.lower().strip()
        
        # 查找对应的playbook文件
        file_path = self.PLAYBOOK_MAP.get(playbook_lower)
        if not file_path:
            # 尝试模糊匹配
            for key, path in self.PLAYBOOK_MAP.items():
                if key in playbook_lower or playbook_lower in key:
                    file_path = path
                    break
        
        if not file_path:
            return SkillResult.fail(
                f"未找到 playbook: {playbook}\n"
                f"可用的 playbook: {', '.join(sorted(set(self.PLAYBOOK_MAP.keys())))}"
            )
        
        full_path = self.references_path / file_path
        if not full_path.exists():
            return SkillResult.fail(f"playbook 文件不存在: {file_path}")
        
        content = self._read_file(full_path)
        if not content:
            return SkillResult.fail(f"无法读取 playbook 文件: {file_path}")
        
        # 如果是index文件，提供子文件路由
        if "00-index" in file_path:
            sub_files = self._list_sub_files(full_path.parent, full_path.name)
            if sub_files:
                content += "\n\n## 子文件路由\n"
                for sf in sub_files:
                    content += f"- {sf}\n"
        
        return SkillResult.ok(
            f"## Playbook: {playbook}\n"
            f"文件: {file_path}\n\n"
            f"{content[:8000]}"  # 限制长度避免token过多
        )

    def _query_payload(self, kwargs: Dict) -> SkillResult:
        """查询特定类型的 payload"""
        vuln_type = kwargs.get("vuln_type", "")
        query = kwargs.get("query", "")
        
        if not vuln_type and not query:
            return SkillResult.fail("需要提供 vuln_type 或 query 参数")
        
        # 从 payloader 目录查找
        payloader_path = self.references_path / "payloader"
        if not payloader_path.exists():
            return SkillResult.fail("payloader 目录不存在")
        
        results = []
        search_term = (vuln_type or query).lower()
        
        # 搜索payloader目录下的文件
        for md_file in payloader_path.rglob("*.md"):
            content = self._read_file(md_file)
            if content and search_term in content.lower():
                # 提取相关段落
                lines = content.split("\n")
                relevant = []
                capturing = False
                for line in lines:
                    if search_term in line.lower():
                        capturing = True
                    if capturing:
                        relevant.append(line)
                        if len(relevant) > 30:
                            break
                    if capturing and line.strip() == "" and len(relevant) > 5:
                        capturing = False
                
                if relevant:
                    results.append({
                        "file": str(md_file.relative_to(self.references_path)),
                        "content": "\n".join(relevant[:30])
                    })
        
        if not results:
            return SkillResult.fail(f"未找到与 '{search_term}' 相关的 payload")
        
        lines = [f"## Payload 查询结果: {search_term}", ""]
        for i, r in enumerate(results[:3], 1):
            lines.append(f"### 来源 {i}: {r['file']}")
            lines.append(r['content'])
            lines.append("")
        
        return SkillResult.ok("\n".join(lines))

    def _query_bypass(self, kwargs: Dict) -> SkillResult:
        """查询 WAF/EDR 绕过技巧"""
        query = kwargs.get("query", "")
        
        bypass_path = self.references_path / "methodology" / "02-bypass-toolkit.md"
        if not bypass_path.exists():
            return SkillResult.fail("bypass toolkit 文件不存在")
        
        content = self._read_file(bypass_path)
        if not content:
            return SkillResult.fail("无法读取 bypass toolkit")
        
        if query:
            # 过滤与查询相关的部分
            lines = content.split("\n")
            relevant = []
            capturing = False
            for line in lines:
                if query.lower() in line.lower():
                    capturing = True
                if capturing:
                    relevant.append(line)
                if capturing and line.startswith("## ") and len(relevant) > 10:
                    capturing = False
            
            if relevant:
                content = "\n".join(relevant[:100])
        
        return SkillResult.ok(
            f"## WAF/EDR 绕过工具集\n"
            f"文件: methodology/02-bypass-toolkit.md\n\n"
            f"{content[:8000]}"
        )

    def _query_fingerprint(self, kwargs: Dict) -> SkillResult:
        """查询国产组件指纹"""
        query = kwargs.get("query", "")
        
        fp_path = self.references_path / "dictionaries" / "chinese-srcfingerprints.md"
        if not fp_path.exists():
            return SkillResult.fail("国产组件指纹库不存在")
        
        content = self._read_file(fp_path)
        if not content:
            return SkillResult.fail("无法读取指纹库")
        
        if query:
            # 过滤与查询相关的部分
            lines = content.split("\n")
            relevant = []
            for line in lines:
                if query.lower() in line.lower():
                    relevant.append(line)
            
            if relevant:
                content = "\n".join(relevant[:50])
        
        return SkillResult.ok(
            f"## 国产组件指纹库\n"
            f"文件: dictionaries/chinese-srcfingerprints.md\n\n"
            f"{content[:8000]}"
        )

    def _query_credentials(self, kwargs: Dict) -> SkillResult:
        """查询默认凭据"""
        query = kwargs.get("query", "")
        
        cred_path = self.references_path / "dictionaries" / "default-credentials-cn.md"
        if not cred_path.exists():
            return SkillResult.fail("默认凭据库不存在")
        
        content = self._read_file(cred_path)
        if not content:
            return SkillResult.fail("无法读取默认凭据库")
        
        if query:
            # 过滤与查询相关的部分
            lines = content.split("\n")
            relevant = []
            for line in lines:
                if query.lower() in line.lower():
                    relevant.append(line)
            
            if relevant:
                content = "\n".join(relevant[:50])
        
        return SkillResult.ok(
            f"## 国产组件默认凭据\n"
            f"文件: dictionaries/default-credentials-cn.md\n\n"
            f"{content[:8000]}"
        )

    def _query_h1_case(self, kwargs: Dict) -> SkillResult:
        """查询 HackerOne 真实案例"""
        query = kwargs.get("query", "")
        vuln_type = kwargs.get("vuln_type", "")
        
        search_term = (query or vuln_type).lower()
        if not search_term:
            return SkillResult.fail("需要提供 query 或 vuln_type 参数")
        
        h1_path = self.references_path / "h1-reports" / "by-weakness"
        if not h1_path.exists():
            return SkillResult.fail("H1案例目录不存在")
        
        results = []
        for md_file in h1_path.glob("*.md"):
            if search_term in md_file.stem.lower():
                content = self._read_file(md_file)
                if content:
                    results.append({
                        "file": md_file.name,
                        "content": content[:2000]
                    })
        
        if not results:
            # 模糊搜索
            for md_file in h1_path.glob("*.md"):
                content = self._read_file(md_file)
                if content and search_term in content.lower():
                    results.append({
                        "file": md_file.name,
                        "content": content[:2000]
                    })
                    if len(results) >= 3:
                        break
        
        if not results:
            return SkillResult.fail(f"未找到与 '{search_term}' 相关的 H1 案例")
        
        lines = [f"## HackerOne 案例: {search_term}", ""]
        for r in results[:3]:
            lines.append(f"### {r['file']}")
            lines.append(r['content'])
            lines.append("")
        
        return SkillResult.ok("\n".join(lines))

    def _list_playbooks(self) -> SkillResult:
        """列出所有可用的 playbook"""
        lines = [
            "=" * 60,
            "  SRC Hunter 可用 Playbook 列表",
            "=" * 60,
            "",
        ]
        
        # 按类别组织
        categories = {
            "注入类": ["sqli", "xss", "ssti", "xxe"],
            "远程执行": ["rce", "deserial"],
            "访问控制": ["idor", "csrf", "logic", "unauth"],
            "信息泄露": ["info", "disclosure"],
            "文件操作": ["path", "traversal", "lfi", "upload"],
            "协议层": ["ssrf", "smuggle", "graphql", "api", "rest"],
            "认证相关": ["oauth", "jwt", "saml"],
            "其他": ["race", "dos", "mobile", "android", "ios", "llm", "prompt", "intranet", "postexp"],
        }
        
        for cat, keys in categories.items():
            lines.append(f"  ### {cat}")
            for key in keys:
                if key in self.PLAYBOOK_MAP:
                    lines.append(f"    - {key}: {self.PLAYBOOK_MAP[key]}")
            lines.append("")
        
        lines.append("  使用 query_playbook(playbook='xxx') 查询具体 playbook。")
        lines.append("=" * 60)
        
        return SkillResult.ok("\n".join(lines))

    # ----------------------------------------------------------------
    # 文件操作工具
    # ----------------------------------------------------------------

    def _read_file(self, path: Path, max_size: int = 50000) -> Optional[str]:
        """安全读取文件内容"""
        try:
            if not path.exists():
                return None
            if path.stat().st_size > max_size:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    return f.read(max_size)
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
        except Exception:
            return None

    def _list_sub_files(self, directory: Path, exclude: str = "") -> List[str]:
        """列出目录下的子文件"""
        try:
            files = []
            for f in sorted(directory.glob("*.md")):
                if f.name != exclude:
                    files.append(f.name)
            return files
        except Exception:
            return []
