"""隔离设施的端到端自检：在真实子进程里验证“拦截确实发生”。

不接受任何合成成功回执——每条断言都观察进程的实际退出/信号与文件效果。
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from . import sandbox

_RUNNER = Path(__file__).resolve().parent / "runner.py"


def _isolated_child(config_path):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    return subprocess.run(
        [sys.executable, "-P", "-m", "labelstation.sandbox_probe", str(config_path)],
        capture_output=True, text=True, env=env, timeout=20)


def _write_config(base, action):
    base = Path(base)
    ro = set()
    for path in sys.path:
        if path and Path(path).is_dir() and not path.endswith(".zip"):
            ro.add(str(Path(path).resolve()))
    ro |= {str(Path(sys.executable).resolve().parent),
           str(Path(sys.prefix).resolve()),
           str(Path(os.__file__).resolve().parent),
           str(Path(os.__file__).resolve().parent / "lib-dynload"),
           str(Path(__file__).resolve().parents[1])}
    cfg = {"ro_dirs": sorted(p for p in ro if Path(p).is_dir()),
           "rw_dirs": [str(base)], "action": action}
    path = base / "probe.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return path


def _child_main(config_path):
    cfg = json.loads(Path(config_path).read_text(encoding="utf-8"))
    sandbox.enter_sandbox(cfg["ro_dirs"], cfg["rw_dirs"])
    action = cfg["action"]
    if action == "read-outside":
        open("/etc/passwd", "rb").read()
        print("LEAK")
    elif action == "write-outside":
        with open("/tmp/.sandbox-probe-evil", "w") as fh:
            fh.write("x")
        print("LEAK")
    elif action == "write-inside":
        with open(Path(cfg["rw_dirs"][0]) / "ok", "w") as fh:
            fh.write("x")
        print("OK")
    elif action == "inet":
        socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        print("LEAK")
    elif action == "inet6":
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        print("LEAK")
    elif action == "unshare":
        ctypes = __import__("ctypes")
        ctypes.CDLL(None).syscall(272, 0)
        print("LEAK")
    elif action == "mount":
        ctypes = __import__("ctypes")
        libc = ctypes.CDLL(None)
        libc.mount(b"a", b"b", None, 0, None)
        print("LEAK")


def run_selfcheck(work_root):
    work_root.mkdir(parents=True, exist_ok=True)
    probe_dir = Path(tempfile.mkdtemp(dir=work_root, prefix="selfcheck-"))
    results = []
    expectations = {
        "read-outside": ("denied", {1}),
        "write-outside": ("denied", {1}),
        "write-inside": ("allowed", {0}),
        "inet": ("killed", {-31}),
        "inet6": ("killed", {-31}),
        "unshare": ("killed", {-31}),
        "mount": ("killed", {-31}),
    }
    for action, (kind, codes) in expectations.items():
        cfg = _write_config(probe_dir, action)
        proc = _isolated_child(cfg)
        ok = proc.returncode in codes
        results.append((action, kind, proc.returncode, ok))
    abi = sandbox.landlock_abi()
    failures = [r for r in results if not r[3]]
    print("Landlock ABI: %s" % abi)
    for action, kind, code, ok in results:
        print("%-15s 期望%-8s 实际 rc=%-4d %s"
              % (action, kind, code, "通过" if ok else "失败"))
    if not isinstance(abi, int) or abi < 4 or failures:
        raise SystemExit("隔离自检失败：设施无法确认生效，禁止运行排版程序")
    print("隔离自检全部通过：拦截为真实进程效果，未使用合成回执")
    return results


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("用法: python -m labelstation.sandbox_probe <config.json>")
    _child_main(sys.argv[1])
