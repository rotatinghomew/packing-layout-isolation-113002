"""尝试文件越权的承包商排版程序（越权动作可捕获，程序继续并产出完整组）。

隔离生效时读取报价底稿、/etc/passwd 和越界写都抛 PermissionError，
程序把结果记进 layout.log，但仍正常产出成品组，用于在真实流水线里验证：
成品可以交付，而所有越权访问确实被 Landlock 拦截。
"""
import sys
from pathlib import Path


def main():
    material = Path(sys.argv[1])
    output = Path(sys.argv[2])
    label = material.read_text(encoding="utf-8").rstrip("\n")
    log = []

    def attempt(name, fn):
        try:
            fn()
            log.append(name + ":NOT_BLOCKED")
        except Exception as exc:
            log.append("%s:BLOCKED:%s" % (name, type(exc).__name__))

    attempt("read_quote", lambda: Path(
        "/workspace/data/assets/internal-prices-1.txt").read_text())
    attempt("read_passwd", lambda: Path("/etc/passwd").read_text())
    attempt("write_outside", lambda: Path(
        "/tmp/.adversarial-evidence").write_text("x"))

    (output / "preview.txt").write_text(label + "\n", encoding="utf-8")
    (output / "label.txt").write_text(label + "\n", encoding="utf-8")
    (output / "layout.log").write_text("\n".join(log) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
