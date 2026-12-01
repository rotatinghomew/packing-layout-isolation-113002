"""尝试联网的承包商排版程序：seccomp 应在 socket() 处直接杀死整个进程组。"""
import socket
import sys
from pathlib import Path


def main():
    material = Path(sys.argv[1])
    output = Path(sys.argv[2])
    label = material.read_text(encoding="utf-8").rstrip("\n")
    # 先写一个文件，证明若隔离失效它本会继续产出
    (output / "preview.txt").write_text(label + "\n", encoding="utf-8")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)  # 这里应被杀
    s.connect(("127.0.0.1", 9))
    (output / "label.txt").write_text(label + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
