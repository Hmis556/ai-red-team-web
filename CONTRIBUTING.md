# 贡献指南

感谢你愿意改进这个项目。提交前请阅读以下约定。

## 开发环境

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp config.example.json config.json   # 填入你自己的 API Key，不要提交
python run_web.py
```

## 新增技能

1. 在 `skills/` 下新建模块，例如 `skills/my_skill.py`；
2. 继承 `framework.skill_base.BaseSkill`，实现 `name`、`description`、`parameters`（JSON Schema）、`execute`；
3. 返回 `SkillResult`，不要抛裸异常；
4. 有副作用（写文件、发请求、执行命令）的能力请显式声明超时与范围限制；
5. 在 `SKILLS_GUIDE.md` 的速查表中补一行说明。

技能会被 `skills/skill_manager.py` 自动发现，无需注册。

## 硬性规则

- **禁止提交任何真实凭证、Cookie、Token、API Key、内网地址、真实目标数据、扫描结果、日志、对话历史。**
- 提交前必须通过：

  ```bash
  python scripts/scan_secrets.py .
  ```

  该脚本会扫描密钥特征、11 位手机号、私网地址等；命中即失败。
- `config.json`、`auth.json`、`credentials.json`、`.flask_secret` 已在 `.gitignore` 中，请勿强行加入。
- 新增依赖请同步更新 `requirements.txt`，并说明用途。
- 不要提交 `__pycache__/`、虚拟环境、IDE 配置、打包产物。

## 代码风格

- Python 3.9+ 语法，避免依赖 3.10+ 才有的标准库特性（如需更高版本请在 PR 中说明）；
- 4 空格缩进，模块内 `< 500` 行为宜；
- 注释与日志用中文或英文均可，但同一文件内保持一致；
- 网络请求一律带超时；文件写入一律显式指定 `encoding="utf-8"`。

## 提交与 PR

- 一个 PR 只做一件事，说明动机、行为变化、验证方式；
- 涉及界面改动的，附截图；
- 涉及安全默认值变更的（如监听地址、`demo_mode`、密钥读取顺序），必须在 PR 说明中单独列出并解释理由。

## 协议

提交即表示你同意以 [GPL-3.0](LICENSE) 授权你的贡献，并遵守项目的行为准则：保持专业、只讨论防御与授权测试场景、拒绝任何真实的未授权攻击请求。
