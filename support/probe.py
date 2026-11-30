"""输出本机 Linux 进程隔离能力。"""
import ctypes
import os
import platform
import resource
import shutil
import subprocess

if platform.system() != "Linux" or platform.machine() != "x86_64":
    raise SystemExit("运行说明需核对 Linux x86_64")

libc = ctypes.CDLL(None, use_errno=True)
abi = libc.syscall(444, 0, 0, 1)
print(f"Linux {platform.release()}，Landlock ABI {abi}，UID {os.getuid()}")
print(f"文件描述符限制 {resource.getrlimit(resource.RLIMIT_NOFILE)}")
print(f"gcc 路径 {shutil.which('gcc')}")
subprocess.run(["gcc", "-dumpfullversion"], check=True)
