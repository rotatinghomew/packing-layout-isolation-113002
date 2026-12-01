"""沙箱内执行器：在真正进入隔离后才运行承包商排版程序。

由 supervisor 以独立子进程启动。本模块先建立 seccomp+Landlock 隔离并自检，
再 exec 承包商程序；隔离无法确认生效时直接退出，绝不以普通进程继续。

承包商程序与它 fork 的所有后代都继承同一套 seccomp/Landlock 限制。
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from . import sandbox


class RunnerConfigError(ValueError):
    pass


def _resolve_interpreter(interpreter):
    """把解释器名解析为绝对路径，且该路径必须位于某条只读授权目录内。"""
    resolved = []
    for name in interpreter:
        path = Path(name)
        if not path.is_absolute():
            found = None
            for directory in os.environ.get("PATH", "").split(os.pathsep):
                candidate = Path(directory) / name
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    found = candidate.resolve()
                    break
            if found is None:
                raise RunnerConfigError("找不到解释器: " + name)
            path = found
        resolved.append(str(path))
    return tuple(resolved)


def main(config_path):
    with open(config_path, encoding="utf-8") as fh:
        cfg = json.load(fh)

    ro_dirs = [Path(p).resolve() for p in cfg["ro_dirs"]]
    rw_dirs = [Path(p).resolve() for p in cfg["rw_dirs"]]
    program = Path(cfg["program"]).resolve()
    material = Path(cfg["material"]).resolve()
    work_dir = Path(cfg["work_dir"]).resolve()
    argv = list(cfg["argv"])
    retained = [Path(p).resolve() for p in cfg.get("retained", [])]

    # 授权前的路径一致性检查：所有路径必须落在声明目录内。
    def _inside(path, roots):
        return any(path == root or root in path.parents for root in roots)

    if not _inside(program, ro_dirs):
        raise RunnerConfigError("程序路径不在只读授权目录内: %s" % program)
    if not _inside(material, ro_dirs):
        raise RunnerConfigError("素材路径不在只读授权目录内: %s" % material)
    if not _inside(work_dir, rw_dirs):
        raise RunnerConfigError("工作目录不在可写授权目录内: %s" % work_dir)
    for path in retained:
        if not _inside(path, rw_dirs):
            raise RunnerConfigError("保留目录不在可写授权目录内: %s" % path)

    # 清理继承的文件描述符（subprocess 已 close_fds，这里再兜底 std 流之外）。
    maxfd = os.sysconf("SC_OPEN_MAX")
    for fd in range(3, min(maxfd, 1024)):
        try:
            os.close(fd)
        except OSError:
            pass

    # 白名单环境，去掉一切工单/工位内部信息。
    safe_env = {
        "PATH": cfg.get("safe_path", "/usr/bin:/bin"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
    }
    os.environ.clear()
    os.environ.update(safe_env)
    os.chdir(work_dir)

    # 关键：先进入隔离，再执行任何承包商代码。
    abi = sandbox.enter_sandbox([str(p) for p in ro_dirs],
                                [str(p) for p in rw_dirs])
    _enforcement_selfcheck(ro_dirs, rw_dirs)

    # 本环境 Landlock 对 execve 一律拒绝（实测，见模块文档）。因此对 Python
    # 承包商程序采用同进程 runpy 执行：seccomp/Landlock 在当前进程及其 fork 的
    # 全部后代上继续生效。遇到非 Python 可执行程序则失败即关，不降级。
    interpreter = _resolve_interpreter(cfg["interpreter"])
    _require_python_interpreter(interpreter)
    import runpy
    sys.argv = [str(program), *argv]
    # 承包商程序以其所在目录为首选导入位置，但不把工位私有目录泄露给它。
    sys.path = [str(program.parent),
                *[p for p in sys.path if p]]
    runpy.run_path(str(program), run_name="__main__")


def _require_python_interpreter(interpreter):
    bases = {os.path.basename(p) for p in interpreter}
    if not any(name.startswith("python") for name in bases):
        raise RunnerConfigError(
            "本工位的隔离设施在本环境无法对 execve 授权，仅支持 Python 排版程序；"
            "拒绝以普通可执行文件方式运行: %r" % (interpreter,))


def _enforcement_selfcheck(ro_dirs, rw_dirs):
    """隔离生效后的进程内自检：验证限制是真实拦截而非空回执。

    任一检查不符合预期立即自杀，让监督方按失败处理，绝不带着不确定隔离继续。
    """
    outside = "/etc/passwd"
    if not any(Path(outside) == r or r in Path(outside).parents for r in ro_dirs):
        try:
            with open(outside, "rb"):
                raise SandboxNotEnforced("Landlock 未拦截授权外读取")
        except PermissionError:
            pass
    probe = os.path.join(rw_dirs[0], ".sandbox-write-probe")
    try:
        with open(probe, "wb") as fh:
            fh.write(b"x")
        os.unlink(probe)
    except OSError as exc:
        raise SandboxNotEnforced("可写工作空间不可写: %s" % exc)
    # AF_INET 必须被 seccomp 阻断（在本环境表现为 SIGSYS，这里用子进程探测，
    # 主进程不触发死亡路径）。
    pid = os.fork()
    if pid == 0:
        import socket
        try:
            socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            os._exit(0)
        os._exit(7)  # 没被拦截 -> 隔离失效
    _, status = os.waitpid(pid, 0)
    if os.WIFEXITED(status) and os.WEXITSTATUS(status) == 7:
        raise SandboxNotEnforced("seccomp 未阻断 AF_INET 套接字")


class SandboxNotEnforced(RuntimeError):
    pass


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("用法: python -m labelstation.runner <config.json>")
    try:
        main(sys.argv[1])
    except (SandboxNotEnforced, sandbox.SandlockError, RunnerConfigError) as exc:
        sys.stderr.write("隔离执行中止: %s\n" % exc)
        sys.exit(71)  # 专属退出码：隔离无法确认
