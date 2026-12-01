"""内容寻址的素材确认库。

工单获准的是“素材逻辑名 + 版本 + SHA-256”，共享路径只用于读取字节。
确认时重新计算哈希：
- 哈希与工单一致 -> 以 sha256 命名固化进工位私有 blob 区，之后只认 blob；
- 路径缺失或哈希不符 -> 抛 MaterialUnavailable，调用方进入等待而不是失败；
- 撤回的版本不允许新确认（已经确认并固化的 blob 仍保留供追查）。

每次执行再把 blob 复制进该次 attempt 私有的 input 目录，从而与共享位置的
任何 inode 别名（硬链接等）彻底脱钩，沙箱只授权这个私有目录。
"""
from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from pathlib import Path


class MaterialUnavailable(Exception):
    """获准版本当前无法按哈希确认，调用方应等待后重试。"""


class MaterialRevoked(Exception):
    """获准版本已被撤回，不得再确认用于新执行。"""


class MaterialStore:
    def __init__(self, base_dir):
        self.base = Path(base_dir)
        self.blobs = self.base / "materials"
        self.blobs.mkdir(parents=True, exist_ok=True)

    def blob_path(self, sha256):
        return self.blobs / sha256

    def is_confirmed(self, sha256):
        path = self.blob_path(sha256)
        if not path.is_file():
            return False
        return _sha256(path) == sha256

    def confirm(self, release, revoked):
        """按工单授权确认素材，返回内容寻址 blob 文件名。"""
        if revoked:
            raise MaterialRevoked("%s@%d 已撤回" % (release.name, release.version))
        target = self.blob_path(release.sha256)
        if self.is_confirmed(release.sha256):
            return target.name
        if not release.path.is_file():
            raise MaterialUnavailable("共享路径不存在: %s" % release.path)
        # 先落到临时文件再原子改名，避免半成品被当成已确认 blob。
        fd, tmp = tempfile.mkstemp(dir=self.blobs, prefix=".incoming-")
        try:
            with os.fdopen(fd, "wb") as out:
                with open(release.path, "rb") as src:
                    shutil.copyfileobj(src, out, length=1 << 20)
                out.flush()
                os.fsync(out.fileno())
            actual = _sha256(Path(tmp))
            if actual != release.sha256:
                raise MaterialUnavailable(
                    "素材 %s@%d 的路径字节与授权哈希不符（路径 %s：%s != %s）"
                    % (release.name, release.version, release.path,
                       actual, release.sha256))
            os.chmod(tmp, 0o444)
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return target.name

    def stage_private_copy(self, blob_name, attempt_input_dir):
        """把已确认 blob 复制进 attempt 私有只读 input 目录。"""
        attempt_input_dir = Path(attempt_input_dir)
        attempt_input_dir.mkdir(parents=True, exist_ok=True)
        src = self.blobs / blob_name
        if _sha256(src) != blob_name:
            raise MaterialUnavailable("blob 损坏: " + blob_name)
        dst = attempt_input_dir / "material.txt"
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o444)
        return dst


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()
