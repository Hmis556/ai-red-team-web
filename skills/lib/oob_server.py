"""
OOB (Out-Of-Band) 回调服务器
轻量级 HTTP 服务器，用于 SSRF 等漏洞的带外验证
支持自动回调检测、超时管理
"""
import asyncio
import json
import logging
import random
import string
import threading
import time
from typing import Dict, Optional
from urllib.parse import urlparse, parse_qs

logger = logging.getLogger(__name__)


class OOBCallbackServer:
    """
    轻量级 OOB 回调服务器
    启动 HTTP 服务，生成唯一回调路径，等待目标服务器发起回调
    """

    def __init__(self, host: str = "0.0.0.0", port: int = 0, timeout: int = 15):
        self.host = host
        self.port = port
        self.timeout = timeout
        self._callbacks: Dict[str, dict] = {}
        self._server = None
        self._thread = None
        self._loop = None

    def start(self) -> bool:
        """启动回调服务器，返回是否成功"""
        try:
            import socket
            from http.server import HTTPServer, BaseHTTPRequestHandler

            # 如果端口为0，自动分配
            if self.port == 0:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.bind((self.host, 0))
                self.port = s.getsockname()[1]
                s.close()

            class CallbackHandler(BaseHTTPRequestHandler):
                server_instance = None

                def do_GET(self):
                    self._record_callback()
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"OK")

                def do_POST(self):
                    content_length = int(self.headers.get("Content-Length", 0))
                    body = self.rfile.read(content_length) if content_length > 0 else b""
                    self._record_callback(body.decode(errors="replace"))
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"OK")

                def _record_callback(self, body: str = ""):
                    path = self.path
                    query = ""
                    if "?" in path:
                        path, query = path.split("?", 1)
                    params = parse_qs(query) if query else {}
                    cb_data = {
                        "path": path,
                        "full_path": self.path,
                        "params": {k: v[0] for k, v in params.items()},
                        "body": body,
                        "headers": dict(self.headers),
                        "timestamp": time.time(),
                        "client_ip": self.client_address[0],
                    }
                    # 提取 callback_id
                    if self.server_instance:
                        cb_id = path.strip("/").split("/")[-1] if "/" in path else path.strip("/")
                        self.server_instance._callbacks[cb_id] = cb_data

                def log_message(self, format, *args):
                    logger.debug(f"OOB: {format % args}")

            CallbackHandler.server_instance = self
            self._server = HTTPServer((self.host, self.port), CallbackHandler)
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._thread.start()
            logger.info(f"OOB回调服务器已启动: http://{self.host}:{self.port}")
            return True

        except Exception as e:
            logger.error(f"OOB回调服务器启动失败: {e}")
            return False

    def stop(self):
        """停止回调服务器"""
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
            logger.info("OOB回调服务器已停止")

    def generate_callback_path(self) -> str:
        """生成唯一的回调路径"""
        cb_id = ''.join(random.choices(string.ascii_lowercase + string.digits, k=16))
        return f"/cb/{cb_id}", cb_id

    async def wait_for_callback(self, cb_id: str, timeout: Optional[int] = None) -> Optional[Dict]:
        """等待回调，最多 timeout 秒"""
        timeout = timeout or self.timeout
        deadline = time.time() + timeout
        while time.time() < deadline:
            if cb_id in self._callbacks:
                return self._callbacks.pop(cb_id)
            await asyncio.sleep(0.5)
        return None

    def get_callback_url(self, path: str) -> str:
        """获取回调完整URL"""
        import socket
        hostname = socket.gethostbyname(socket.gethostname())
        return f"http://{hostname}:{self.port}{path}"

    def get_local_callback_url(self, path: str) -> str:
        """获取本机回调URL（127.0.0.1）"""
        return f"http://127.0.0.1:{self.port}{path}"

    @property
    def is_running(self) -> bool:
        return self._server is not None and self._thread is not None and self._thread.is_alive()


# 全局单例
_oob_instance: Optional[OOBCallbackServer] = None


def get_oob_server(port: int = 0, timeout: int = 15) -> Optional[OOBCallbackServer]:
    """获取或创建全局OOB服务器实例"""
    global _oob_instance
    if _oob_instance is None or not _oob_instance.is_running:
        _oob_instance = OOBCallbackServer(port=port, timeout=timeout)
        if not _oob_instance.start():
            return None
    return _oob_instance


def stop_oob_server():
    """停止全局OOB服务器"""
    global _oob_instance
    if _oob_instance:
        _oob_instance.stop()
        _oob_instance = None
