# SSH Client Skill 使用指南

## 📂 文件位置
`skills/ssh_client.py`

## 🚀 功能简介
这是一个基于 Python 编写的轻量级 SSH 客户端工具。它封装了系统的 SSH 和 SCP 命令，提供了编程式的接口来管理远程连接、执行命令以及传输文件。

### 主要特性：
- **远程命令执行**：安全地执行单条命令并获取输出。
- **交互式 Shell**：支持直接进入远程终端。
- **文件传输**：通过封装 SCP 实现本地与远程之间的文件上传/下载。
- **自动化友好**：自动跳过主机密钥确认（StrictHostKeyChecking=no）。

## 💻 使用方法

### 1. 作为模块导入使用
你可以将 `SSHClient` 类导入到你的其他项目中：

```python
from skills.ssh_client import SSHClient

# 初始化客户端
client = SSHClient(
    host="192.168.1.100",
    user="admin",
    port=22,
    keyfile="/path/to/private_key"
)

# 执行远程命令
result = client.exec_command("cat /etc/passwd")
if result["success"]:
    print(result["stdout"])
else:
    print(f"Error: {result['stderr']}")

# 进入交互式模式
# client.interactive_shell()
```

### 2. 命令行运行
直接在终端中运行脚本进行交互连接：

```bash
python skills/ssh_client.py <host> [user] [port] [keyfile]

# 示例：
python skills/ssh_client.py example.com root 22 ~/.ssh/id_rsa
```

## 🛠️ API 说明

| 方法 | 描述 | 参数 | 返回值 |
|------|------|------|--------|
| `exec_command(cmd)` | 执行远程命令 | `cmd`: 字符串<br>`timeout`: 超时秒数 | 字典 (status, stdout, stderr) |
| `interactive_shell()` | 打开交互终端 | 无 | 阻塞直到断开 |
| `upload_file(local, remote)` | 上传文件 | 本地路径, 远程路径 | 布尔值 |
| `download_file(remote, local)` | 下载文件 | 远程路径, 本地路径 | 布尔值 |
