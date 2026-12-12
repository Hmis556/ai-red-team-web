# AI Red-Team Web

An AI-agent framework for authorized security testing. Skills are exposed to the LLM as tools; the agent drives them through a desktop GUI (tkinter) or a web GUI (Flask).

> ⚠️ **Authorized testing only.** This tool runs shell commands, reads/writes files and sends network requests. Use it only against systems you own or are explicitly authorized to test. See [SECURITY.md](SECURITY.md).

## Why this exists

This is an AI red-team framework I built during a summer break, learning as I went with DeepSeek — and my first real attempt at red-team tooling.

It follows one rule: **every capability is a plugin**. If you want the agent to do something new, drop a skill file into `skills/`; the core only exposes skills as LLM tools and stays out of the way.

Real-world mileage is modest: it completed one enterprise SRC bounty task and supported several rounds of JS reverse-engineering and API analysis. For a first attempt I think that is a fair result — it showed that an agent which plans first, picks tools deliberately and checks its own results can genuinely absorb a good share of the repetitive work.

The weak spots are honest ones: orchestration still leans on the model's judgement, long multi-step runs are uneven, and report quality follows the model. Issues and pull requests that take these apart are very welcome.

It is open source because it always stood on other people's open source — src-hunter's corpus, public tool documentation, and a long list of lessons learned the hard way. My in-house MCP toolbox will be open sourced next.

The internet's original mission is to open source, co-create and share. I would like to keep carrying it.

If it saves you a few hours, or gets you to write your first skill, this project has already paid for itself.

## Features

- Skill-based tool calling with automatic discovery (`skills/*.py`)
- Web GUI (chat, streaming, session management, workspace file editor) and desktop GUI
- Workspace sandbox (`demo_mode`) restricting file access to `workspace/<session>/`
- Parallel skill execution with retries and progress reporting
- Credential manager for API/browser logins
- `src_hunter` workflow: intake → recon → enum → hunt → report, with bundled playbooks and payload references

## Quick start

Requires Python 3.9+ (verified on 3.14).

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp config.example.json config.json   # then set openai.api_key / base_url / model

python run_web.py     # web GUI at http://127.0.0.1:5000
python main.py        # desktop GUI
```

Web login: user `admin`. The password comes from `WEB_PASSWORD`, else `auth.json`, else a random password generated on first start (printed once and stored as a sha256 hash).

```bash
WEB_PASSWORD='your-strong-password' python run_web.py
```

Any OpenAI-compatible Chat Completions endpoint works via `openai.base_url` + `openai.model`.

## Security notes

- Binds to `127.0.0.1` by default. Binding elsewhere exposes local command/file skills — put it behind auth and network allow-lists.
- `agent.demo_mode` defaults to `true` (file operations confined to `workspace/`).
- `config.json`, `auth.json`, `credentials.json`, `.flask_secret`, `logs/`, `history/`, `workspace/` are git-ignored. Never commit them.
- Run `python scripts/scan_secrets.py .` before publishing.

## Third party

Bundled `src-hunter` reference corpus comes from [MyuriKanao/src-hunter-skill](https://github.com/MyuriKanao/src-hunter-skill) (MIT). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE). The bundled src-hunter corpus remains MIT-licensed; the two are compatible.
