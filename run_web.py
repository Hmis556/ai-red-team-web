#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AI Agent Web GUI - 启动脚本
用法:
    python run_web.py                  # 默认 127.0.0.1:5000
    python run_web.py --host 0.0.0.0   # 局域网访问
    python run_web.py --port 8080      # 自定义端口
    python run_web.py --debug          # 调试模式
    python run_web.py -c config.json   # 指定配置文件
"""
import sys
from pathlib import Path

# 将项目根目录加入 sys.path
_ROOT = Path(__file__).parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from web_app.server import main

if __name__ == "__main__":
    main()
