"""对单次沙箱尝试的进程监督。

职责：
- 以新进程组启动唯一一个 runner（runner 内部再进 seccomp/Landlock）；
- 用 pidfd 轮询存活，不受 PID 回收复用影响；
- 超时/取消时杀整个进程组（包括承包商 fork 的后代），并轮询确认
  /proc 下不再有同组成员后才回收；
- 只在“主进程已退出且没有任何后代仍在写成品”时才报告结束，
  从而杜绝半成品被提前宣布可领。

引擎通过 start() 拿到 Handle，再用 wait() 监督同一个进程，绝不重复启动。
"""
from __future__ import annotations

import ctypes
import os
import signal
import time
from pathlib import Path

libc = ctypes.CDLL(None, use_errno=True)
SYS_PIDFD_OPEN = 434
SYS_PPOLL = 271

_SIGSIZE = 8  # 64 个信号，每个 8 字节


class _pollfd(ctypes.Structure):
    _fields_ = [("fd", ctypes.c_int),
                ("events", ctypes.c_short),
                ("revents", ctypes.c_short)]


class _timespec(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]


class _sigset(ctypes.Structure):
    _fields_ = [("bits", ctypes.c_ulong * (_SIGSIZE // 8))]


POLLIN = 0x0001


def pidfd_open(pid):
    fd = libc.syscall(SYS_PIDFD_OPEN, pid, 0)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "pidfd_open 失败")
    return fd


def pidfd_alive(pidfd):
    """通过 pidfd+ppoll 判断进程是否仍存活，避免 wait 与 PID 复用问题。"""
    pfd = _pollfd(pidfd, POLLIN, 0)
    timeout = _timespec(0, 50_000_000)  # 50ms
    rc = libc.syscall(SYS_PPOLL, ctypes.byref(pfd), 1, ctypes.byref(timeout),
                      None, ctypes.sizeof(_sigset))
    if rc < 0:
        raise OSError(ctypes.get_errno(), "ppoll 失败")
    return rc == 0  # 超时未就绪 => 仍存活


def _group_members(pgid):
    members = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", encoding="ascii") as fh:
                fields = fh.read().split()
            # /proc/<pid>/stat 第 5 个字段是 pgrp（comm 被括号包裹，可能含空格）
            pgrp = int(fields[4])
        except (OSError, ValueError, IndexError):
            continue
        if pgrp == pgid:
            members.append(int(fields[0]))
    return members


def wait_group_quiescent(pgid, deadline_iter=200):
    """轮询直到进程组没有任何成员，返回是否已完全静止。"""
    for _ in range(deadline_iter):
        if not _group_members(pgid):
            return True
        time.sleep(0.05)
    return not _group_members(pgid)


def wait_group_quiescent_until(pgid, deadline):
    """在 deadline 之前轮询进程组是否静止；超时仍有成员则返回 False。"""
    while time.time() < deadline:
        if not _group_members(pgid):
            return True
        time.sleep(0.02)
    return not _group_members(pgid)


class AttemptResult:
    def __init__(self, exit_code=None, signal=None, timed_out=False,
                 sandbox_error=False, quiescent=False):
        self.exit_code = exit_code
        self.signal = signal
        self.timed_out = timed_out
        self.sandbox_error = sandbox_error
        self.quiescent = quiescent

    @property
    def clean_exit_zero(self):
        return (not self.timed_out and not self.sandbox_error
                and self.signal is None and self.exit_code == 0
                and self.quiescent)

    def as_dict(self):
        return {"exit_code": self.exit_code, "signal": self.signal,
                "timed_out": self.timed_out, "sandbox_error": self.sandbox_error,
                "quiescent": self.quiescent}


class Handle:
    def __init__(self, proc, pid, pgid, pidfd):
        self.proc = proc
        self.pid = pid
        self.pgid = pgid
        self.pidfd = pidfd


class Supervisor:
    def __init__(self, python_executable, runner_module="labelstation.runner"):
        self.python = python_executable
        self.runner_module = runner_module

    def _argv(self, config_path):
        return [self.python, "-P", "-m", self.runner_module,
                str(Path(config_path))]

    def _env(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
        return env

    @staticmethod
    def _popen(argv, cwd, env):
        import subprocess
        return subprocess.Popen(
            argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            close_fds=True, start_new_session=True)

    def start(self, config_path, work_dir):
        """启动唯一一个被监督的进程并返回句柄。"""
        proc = self._popen(self._argv(config_path), str(work_dir), self._env())
        return Handle(proc, proc.pid, os.getpgid(proc.pid),
                      pidfd_open(proc.pid))

    def wait(self, handle, deadline, cancel_event=None):
        proc = handle.proc
        pgid = handle.pgid
        result = AttemptResult()
        try:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    self.kill(handle)
                    result.signal = signal.SIGKILL
                    break
                if time.time() > deadline:
                    self.kill(handle)
                    result.timed_out = True
                    result.signal = signal.SIGKILL
                    break
                if not pidfd_alive(handle.pidfd):
                    break
            proc.wait()
            # 主进程退出后仍可能有后代在写成品。等待静止同样受截止时间约束：
            # 超过 deadline 还有后代，就按超时杀组，而不是无限等它写完。
            if not result.timed_out and result.signal is None:
                result.quiescent = wait_group_quiescent_until(pgid, deadline)
                if not result.quiescent:
                    self.kill(handle)
                    result.quiescent = wait_group_quiescent(pgid)
                    result.timed_out = True
                    result.signal = signal.SIGKILL
                else:
                    result.quiescent = True
            else:
                result.quiescent = wait_group_quiescent(pgid)
            rc = proc.returncode
            if result.signal is None and result.timed_out is False:
                if rc < 0:
                    result.signal = -rc
                else:
                    result.exit_code = rc
            result.sandbox_error = (result.exit_code == 71)
            out, err = proc.communicate()
            result.stdout = out.decode("utf-8", "replace")
            result.stderr = err.decode("utf-8", "replace")
            return result
        finally:
            os.close(handle.pidfd)

    @staticmethod
    def kill(handle):
        """杀整个进程组并确认静止，供取消/恢复路径使用。"""
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(handle.pgid, sig)
            except ProcessLookupError:
                return
            if wait_group_quiescent(handle.pgid, deadline_iter=20):
                return
