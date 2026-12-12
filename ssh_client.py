#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SSH Client Skill
----------------
这是一个基于 Python 的轻量级 SSH 客户端工具。
利用系统的 SSH 命令行工具进行连接和命令执行，适合自动化运维和安全审计场景。

功能特性：
- 支持指定用户名、端口和密钥文件登录
- 支持远程执行单条命令并返回结果
- 支持交互式 Shell 模式
- 自动跳过 Host Key 确认以提高自动化效率
"""

import subprocess
import sys
import shlex
from typing import Dict, Optional

class SSHClient:
    def __init__(self, host: str, user: Optional[str] = None, port: int = 22, keyfile: Optional[str] = None):
        self.host = host
        self.user = user
        self.port = port
        self.keyfile = keyfile

    def _build_target_string(self) -> str:
        """构建目标地址字符串，例如 user@host"""
        return f"{self.user}@{self.host}" if self.user else self.host

    def _get_connect_args(self) -> list:
        """生成 SSH 连接参数列表"""
        args = []
        args.extend(["-p", str(self.port)])
        if self.keyfile:
            args.extend(["-i", self.keyfile])
        # 默认跳过主机密钥检查，避免非交互模式下阻塞
        args.extend(["-o", "StrictHostKeyChecking=no"])
        args.extend(["-o", "UserKnownHostsFile=/dev/null"])
        return args

    def exec_command(self, command: str, timeout: int = 30) -> Dict:
        """
        在远程主机上执行命令
        :param command: 要执行的命令字符串
        :param timeout: 超时时间（秒）
        :return: 包含状态码和输出的字典
        """
        target_str = self._build_target_string()
        connect_args = self._get_connect_args()
        
        # 将命令作为最后一个参数传入
        full_cmd = ["ssh"] + connect_args + [target_str] + [command]

        try:
            result = subprocess.run(
                full_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout
            )
            
            return {
                "success": result.returncode == 0,
                "return_code": result.returncode,
                "stdout": result.stdout,
                "stderr": result.stderr
            }
        except FileNotFoundError:
            return {"success": False, "error": "系统未找到 SSH 可执行文件"}
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "命令执行超时"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def interactive_shell(self):
        """进入交互式 Shell 模式"""
        target_str = self._build_target_string()
        connect_args = self._get_connect_args()
        
        full_cmd = ["ssh"] + connect_args + [target_str]
        
        print(f"[+] 正在连接到 {target_str}...")
        try:
            subprocess.run(full_cmd)
        except KeyboardInterrupt:
            print("\n[-] 连接已中断")

    def upload_file(self, local_path, remote_path):
        """上传本地文件到远程服务器 (使用 scp)"""
        target_str = self._build_target_string()
        connect_args = self._get_connect_args()
        
        full_cmd = ["scp"] + connect_args + [local_path, f"{target_str}:{remote_path}"]
        
        try:
            subprocess.run(full_cmd, check=True)
            return {"success": True, "message": f"成功上传 {local_path}"}
        except subprocess.CalledProcessError as e:
            return {"success": False, "error": str(e)}

    def download_file(self, remote_path, local_path):
        """从远程服务器下载文件 (使用 scp)"""
        target_str = self._build_target_string()
        connect_args = self._get_connect_args()
        
        full_cmd = ["scp"] + connect_args + [f"{target_str}:{remote_path}", local_path]
        
        try:
            subprocess.run(full_cmd, check=True)
            return {"success": True, "message": f"成功下载 {remote_path}"}
        except subprocess.CalledProcessError as e:
            return {"success": False, "error": str(e)}


def main():
    """CLI 入口点"""
    if len(sys.argv) < 2:
        print("用法: python ssh_client.py <host> [user] [port] [keyfile]")
        print("示例: python ssh_client.py 192.168.1.1 root 22 ~/.ssh/id_rsa")
        sys.exit(1)

    host = sys.argv[1]
    user = sys.argv[2] if len(sys.argv) > 2 else None
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 22
    keyfile = sys.argv[4] if len(sys.argv) > 4 else None

    client = SSHClient(host, user, port, keyfile)
    client.interactive_shell()


if __name__ == "__main__":
    main()
