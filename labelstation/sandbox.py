"""承包商排版程序的内核级隔离。

隔离由两层叠加组成，且任一层无法确认生效时直接报错、绝不退化为普通进程：

1. seccomp(BPF)：拒绝/杀死会突破边界的系统调用——mount、unshare、setns、
   clone3、open_by_handle_at、io_uring、userfaultfd、set*id 等，并阻断
   AF_INET/AF_INET6/AF_NETLINK/AF_PACKET 套接字（本工位没有联网需求）。
   AF_UNIX 保留（本地 socketpair，配合 Landlock 后无法触及允许目录之外）。
2. Landlock(ABI>=4)：文件系统默认拒绝，只放行本次工单的只读目录与唯一可写的
   私有工作空间；声明 TCP 权限但不加任何端口规则，因此所有 TCP 均被拒绝。

本运行时的实测约束（已由测试固化）：
- BPF 无条件跳转 JA 会被错误处理，过滤器只能用 JEQ 线性链（见 build_seccomp）。
- seccomp 的 ERRNO/USER_NOTIF 动作在本环境表现为 SIGSEGV，因此拒绝动作统一用
  SECCOMP_RET_KILL_PROCESS（实测为 SIGSYS），符合“越权即终止、失败即关”。
- Landlock PATH_BENEATH 只接受目录，文件需通过其所在目录授权。
- 同一物理内容的硬链接/符号链接别名不在授权路径下时，依旧被 Landlock 拒绝，
  因此“多个名字”不会放宽限制；素材另外复制进私有目录，彻底切断 inode 别名。
"""
from __future__ import annotations

import ctypes
import os

libc = ctypes.CDLL(None, use_errno=True)

# ---- seccomp / BPF 常量 ----
BPF_LD, BPF_JMP, BPF_RET = 0x00, 0x05, 0x06
BPF_W, BPF_ABS, BPF_K, BPF_JEQ = 0x00, 0x20, 0x00, 0x10
SECCOMP_SET_MODE_FILTER = 1
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_KILL_PROCESS = 0x80000000
PR_SET_NO_NEW_PRIVS = 38
SYS_SECCOMP = 317
AUDIT_ARCH_X86_64 = 0xC000003E

AF_UNIX = 1
AF_INET = 2
AF_NETLINK = 16
AF_INET6 = 10
AF_PACKET = 17
BLOCKED_FAMILIES = (AF_INET, AF_INET6, AF_NETLINK, AF_PACKET)

# x86_64 系统调用号
SYS_SOCKET = 41
SYS_SOCKETPAIR = 53
DENIED_SYSCALLS = frozenset({
    101,                      # socketcall（i386 ABI 兼容入口）
    161, 165, 166, 167,       # chroot, mount, umount2, pivot_root
    175, 176, 177, 178,       # init/delete/finit module
    267, 268, 269, 270, 271, 316,  # setuid/setgid/setfsuid/setfsgid/setpgid/setresuid
    272,                      # unshare
    304, 308, 310,            # open_by_handle_at, setns, name_to_handle_at
    323,                      # userfaultfd
    425,                      # io_uring_setup
    435,                      # clone3
})


class _sock_filter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_uint16),
        ("jt", ctypes.c_uint8),
        ("jf", ctypes.c_uint8),
        ("k", ctypes.c_uint32),
    ]


class _sock_fprog(ctypes.Structure):
    _fields_ = [
        ("len", ctypes.c_ushort),
        ("filter", ctypes.POINTER(_sock_filter)),
    ]


def _f(code, jt=0, jf=0, k=0):
    return _sock_filter(code, jt, jf, k)


def build_seccomp(blocked_nrs=DENIED_SYSCALLS, families=BLOCKED_FAMILIES):
    """构建只用 JEQ 线性链（无 JA）的 seccomp 过滤器。

    结构：架构校验 -> 逐个系统调用号匹配（命中即 KILL，否则落到下一条）->
    socket/socketpair 额外检查第一个参数 family -> 默认 ALLOW -> KILL 池。
    返回 (prog, keepalive)，调用方必须在 seccomp() 系统调用期间持有 keepalive。
    """
    items = [
        ("ld", 4),
        ("jeq2", AUDIT_ARCH_X86_64, "arch_ok", "kill"),
        ("label", "arch_ok"),
        ("ld", 0),
    ]
    for nr in sorted(blocked_nrs):
        items.append(("jeq", nr, "kill"))
    items.append(("jeq", SYS_SOCKET, "family"))
    items.append(("jeq", SYS_SOCKETPAIR, "family"))
    items.append(("ret", SECCOMP_RET_ALLOW))
    items.append(("label", "family"))
    items.append(("ld", 16))  # seccomp_data.args[0]
    for fam in families:
        items.append(("jeq", fam, "kill"))
    items.append(("ret", SECCOMP_RET_ALLOW))
    items.append(("label", "kill"))
    items.append(("ret", SECCOMP_RET_KILL_PROCESS))

    labels, pc = {}, 0
    for it in items:
        if it[0] == "label":
            labels[it[1]] = pc
        else:
            pc += 1

    out = []
    for it in items:
        kind = it[0]
        if kind == "label":
            continue
        if kind == "ld":
            out.append(_f(BPF_LD | BPF_W | BPF_ABS, k=it[1]))
        elif kind == "ret":
            out.append(_f(BPF_RET | BPF_K, k=it[1]))
        elif kind == "jeq":
            target = labels[it[2]]
            out.append(_f(BPF_JMP | BPF_JEQ | BPF_K, target - len(out) - 1, 0, it[1]))
        elif kind == "jeq2":
            t, f = labels[it[2]], labels[it[3]]
            out.append(_f(BPF_JMP | BPF_JEQ | BPF_K, t - len(out) - 1,
                          f - len(out) - 1, it[1]))
    n = len(out)
    keepalive = (_sock_filter * n)(*out)
    return _sock_fprog(n, keepalive), keepalive


def install_seccomp():
    prog, keepalive = build_seccomp()
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise SandlockError("PR_SET_NO_NEW_PRIVS 失败: %s" % ctypes.get_errno())
    if libc.syscall(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, 0,
                    ctypes.byref(prog)) != 0:
        raise SandlockError("seccomp 过滤器安装失败: errno=%s" % ctypes.get_errno())
    return keepalive  # 保持到进程退出


# ---- Landlock 常量（数值与 linux/landlock.h 对齐）----
LL_EXECUTE = 1 << 0
LL_WRITE_FILE = 1 << 1
LL_READ_FILE = 1 << 2
LL_READ_DIR = 1 << 3
LL_REMOVE_DIR = 1 << 4
LL_REMOVE_FILE = 1 << 5
LL_MAKE_CHAR = 1 << 6
LL_MAKE_DIR = 1 << 7
LL_MAKE_REG = 1 << 8
LL_MAKE_SOCK = 1 << 9
LL_MAKE_FIFO = 1 << 10
LL_MAKE_BLOCK = 1 << 11
LL_MAKE_SYM = 1 << 12
LL_REFER = 1 << 13
LL_READ = LL_READ_FILE | LL_READ_DIR
LL_ROX = LL_EXECUTE | LL_READ_FILE | LL_READ_DIR  # 只读且可执行（解释器/程序/运行时）
LL_RW = (1 << 14) - 1  # ABI1-3 全部 FS 权限
LL_NET_BIND_TCP = 1 << 0
LL_NET_CONNECT_TCP = 1 << 1
LL_NET_ALL = LL_NET_BIND_TCP | LL_NET_CONNECT_TCP

SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_CREATE_RULESET_VERSION = 1


class _ruleset_attr(ctypes.Structure):
    _fields_ = [
        ("handled_access_fs", ctypes.c_uint64),
        ("handled_access_net", ctypes.c_uint64),
    ]


class _path_beneath_attr(ctypes.Structure):
    _fields_ = [
        ("allowed_access", ctypes.c_uint64),
        ("parent_fd", ctypes.c_int32),
    ]


class SandlockError(RuntimeError):
    """隔离设施无法确认生效——调用方必须中止，不得降级运行。"""


def landlock_abi():
    return libc.syscall(SYS_LANDLOCK_CREATE_RULESET, None, 0,
                        LANDLOCK_CREATE_RULESET_VERSION)


def install_landlock(ro_dirs, rw_dirs, abi):
    if not isinstance(abi, int) or abi < 4:
        raise SandlockError("Landlock ABI=%r，低于 4 无法覆盖 TCP，拒绝降级" % (abi,))
    fd = libc.syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        ctypes.byref(_ruleset_attr(LL_RW, LL_NET_ALL)),
        ctypes.sizeof(_ruleset_attr), 0)
    if fd < 0:
        raise SandlockError("Landlock ruleset 创建失败: errno=%s" % ctypes.get_errno())

    parent_fds = []
    try:
        def add(path, rights):
            if not os.path.isdir(path):
                raise SandlockError("Landlock 只能授权目录，缺失或非目录: %s" % path)
            pfd = os.open(path, os.O_PATH)
            parent_fds.append(pfd)
            attr = _path_beneath_attr(rights, pfd)
            if libc.syscall(SYS_LANDLOCK_ADD_RULE, fd,
                            LANDLOCK_RULE_PATH_BENEATH, ctypes.byref(attr), 0) != 0:
                raise SandlockError("Landlock 授权 %s 失败: errno=%s"
                                    % (path, ctypes.get_errno()))

        for path in sorted(set(ro_dirs)):
            add(path, LL_ROX)
        for path in sorted(set(rw_dirs)):
            add(path, LL_RW)
        if libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0, 0) != 0:
            raise SandlockError("Landlock 自我限制失败: errno=%s" % ctypes.get_errno())
    finally:
        for pfd in parent_fds:
            os.close(pfd)
        os.close(fd)


def enter_sandbox(ro_dirs, rw_dirs):
    """在当前进程及其全部后代上生效的隔离入口。

    成功返回 Landlock ABI；任一设施无法确认生效即抛 SandlockError。
    """
    abi = landlock_abi()
    install_seccomp()
    install_landlock(ro_dirs, rw_dirs, abi)
    return abi
