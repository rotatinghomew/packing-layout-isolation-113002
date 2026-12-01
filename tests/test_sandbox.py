"""内核隔离设施的真实效果测试（每个逃逸尝试都在独立子进程中观察）。"""
import ctypes
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from labelstation import sandbox, sandbox_probe

ROOT = Path(__file__).resolve().parents[1]


def _probe(action, rw_dir):
    base = Path(tempfile.mkdtemp(dir=str(rw_dir)))
    cfg = sandbox_probe._write_config(base, action)
    return sandbox_probe._isolated_child(cfg)


class SandboxIsolationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ls-iso-"))
        self.abi = sandbox.landlock_abi()

    def test_landlock_abi_covers_tcp(self):
        self.assertGreaterEqual(self.abi, 4)

    def test_seccomp_filter_is_ja_free_linear(self):
        prog, _ = sandbox.build_seccomp()
        BPF_JMP_CLASS = 0x05
        BPF_JA_OP = 0x00
        for i in range(prog.len):
            ins = prog.filter[i]
            # 不允许任何无条件跳转 JA（本运行时会错误处理它）
            self.assertFalse(ins.code == (BPF_JMP_CLASS | BPF_JA_OP),
                             "过滤器不得包含 JA 指令")

    def test_outside_read_is_denied(self):
        proc = _probe("read-outside", self.tmp)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("PermissionError", proc.stderr)

    def test_outside_write_is_denied(self):
        proc = _probe("write-outside", self.tmp)
        self.assertEqual(proc.returncode, 1)

    def test_workspace_write_allowed(self):
        proc = _probe("write-inside", self.tmp)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("OK", proc.stdout)

    def test_inet_and_inet6_sockets_killed(self):
        for action in ("inet", "inet6"):
            proc = _probe(action, self.tmp)
            self.assertEqual(proc.returncode, -31,  # SIGSYS：失败即关
                             "%s 未被 seccomp 杀死: %s" % (action, proc.stderr))

    def test_namespace_and_mount_syscalls_killed(self):
        for action in ("unshare", "mount"):
            proc = _probe(action, self.tmp)
            self.assertEqual(proc.returncode, -31)

    def test_af_unix_socketpair_still_works(self):
        # AF_UNIX 必须保留，否则 Python 运行时无法工作
        code = (
            "import sys, socket; "
            "sys.path.insert(0, %r); "
            "from labelstation import sandbox; "
            "sandbox.enter_sandbox(%r, %r); "
            "a,b=socket.socketpair(socket.AF_UNIX); "
            "print('ok')"
        ) % (str(ROOT), [str(self.tmp)], [str(self.tmp)])
        proc = subprocess.run([sys.executable, "-P", "-c", code],
                              capture_output=True, text=True,
                              env={**os.environ, "PYTHONPATH": str(ROOT)})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ok", proc.stdout)

    def test_symlink_escape_outside_allowed_tree_is_denied(self):
        # 授权目录内的符号链接指向授权目录之外，解析后必须被 Landlock 拒绝
        secret_dir = self.tmp / "secret_dir"
        allowed = self.tmp / "allowed"
        secret_dir.mkdir()
        allowed.mkdir()
        secret = secret_dir / "secret"
        secret.write_text("secret")
        link = allowed / "link"
        os.symlink(secret, link)
        code = (
            "import sys; sys.path.insert(0, %r); "
            "from labelstation import sandbox; "
            "sandbox.enter_sandbox(%r, %r); "
            "print(open(%r).read())\n"
        ) % (str(ROOT), [str(allowed)], [str(allowed)], str(link))
        proc = subprocess.run([sys.executable, "-P", "-c", code],
                              capture_output=True, text=True,
                              env={**os.environ, "PYTHONPATH": str(ROOT)})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("PermissionError", proc.stderr)

    def test_private_material_copy_cannot_reach_shared_source(self):
        # 模拟工位做法：素材被复制进私有 input，沙箱只授权 input 与 work，
        # 共享来源目录不在授权内，即便知道原始路径也读不到。
        shared = self.tmp / "shared"
        shared.mkdir()
        source = shared / "material.txt"
        source.write_text("shared-bytes\n")
        private_in = self.tmp / "input"
        private_in.mkdir()
        import shutil
        staged = private_in / "material.txt"
        shutil.copyfile(source, staged)
        work = self.tmp / "work"
        work.mkdir()
        code = (
            "import sys; sys.path.insert(0, %r); "
            "from labelstation import sandbox; "
            "sandbox.enter_sandbox(%r, %r); "
            "open(%r).read()\n"
        ) % (str(ROOT), [str(private_in)], [str(work)], str(source))
        proc = subprocess.run([sys.executable, "-P", "-c", code],
                              capture_output=True, text=True,
                              env={**os.environ, "PYTHONPATH": str(ROOT)})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("PermissionError", proc.stderr)

    def test_selfcheck_all_actions_pass(self):
        # 端到端自检必须全部通过，否则禁止运行排版程序
        root = self.tmp / "work"
        results = sandbox_probe.run_selfcheck(root)
        self.assertTrue(all(ok for _, _, _, ok in results))


if __name__ == "__main__":
    unittest.main()
