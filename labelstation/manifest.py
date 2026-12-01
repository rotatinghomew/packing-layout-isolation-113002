"""素材发放清单的读取、校验与版本解析。

授权以（工单号码、承包商、素材逻辑名、版本）为准。素材条目给出的是排队时刻
的共享路径与 SHA-256；真正执行前还会按哈希重新核对（见 materials.py），
所以路径内容在排队期间被替换时，仍按工单获准的版本字节处理，核对不上就等待。
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ManifestError(ValueError):
    """清单结构或授权关系不合法。"""


def _parse_time(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class MaterialRelease:
    vendor: str
    name: str
    version: int
    path: Path          # 清单记录的共享只读路径（排队时刻）
    sha256: str
    key: tuple = field(init=False, repr=False)

    def __post_init__(self):
        object.__setattr__(self, "key", (self.name, self.version))


@dataclass(frozen=True)
class ProgramSpec:
    vendor: str
    program: Path
    interpreter: tuple
    delay_argument: bool
    output_group: tuple
    internal_files: tuple


@dataclass(frozen=True)
class Ticket:
    id: str
    revision: int
    vendor: str
    slot: str
    asset: str
    asset_version: int
    retained: tuple

    @property
    def key(self):
        return (self.id, self.revision)


@dataclass(frozen=True)
class Revocation:
    asset: str
    version: int
    at: datetime

    @property
    def key(self):
        return (self.asset, self.version)


class Manifest:
    def __init__(self, raw, root):
        self.root = Path(root).resolve()
        self.releases = {}
        for item in raw.get("materials", []):
            if not _SHA256_RE.match(item["sha256"]):
                raise ManifestError("素材 %s 的 sha256 不是 64 位小写十六进制"
                                    % item.get("name"))
            rel = MaterialRelease(
                vendor=item["vendor"], name=item["name"],
                version=int(item["version"]),
                path=(self.root / item["file"]).resolve(),
                sha256=item["sha256"])
            if rel.key in self.releases:
                raise ManifestError("素材 %s 版本 %d 重复登记" % rel.key)
            self.releases[rel.key] = rel

        self.programs = {}
        for item in raw.get("programs", []):
            spec = ProgramSpec(
                vendor=item["vendor"],
                program=(self.root / item["program"]).resolve(),
                interpreter=tuple(item.get("interpreter", [])),
                delay_argument=bool(item.get("delay_argument", False)),
                output_group=tuple(item["output_group"]),
                internal_files=tuple(item.get("internal_files", ())))
            if not spec.output_group:
                raise ManifestError("承包商 %s 的成品组为空" % spec.vendor)
            if spec.vendor in self.programs:
                raise ManifestError("承包商 %s 的程序重复登记" % spec.vendor)
            self.programs[spec.vendor] = spec

        self.tickets = []
        seen = set()
        for item in raw.get("tickets", []):
            ticket = Ticket(
                id=item["id"], revision=int(item["revision"]),
                vendor=item["vendor"], slot=item["slot"],
                asset=item["asset"], asset_version=int(item["asset_version"]),
                retained=tuple(item.get("retained", ())))
            if ticket.key in seen:
                raise ManifestError("工单 %s 修订 %d 重复" % ticket.key)
            seen.add(ticket.key)
            self.tickets.append(ticket)
        self._validate_authorization()

        self.revocations = {}
        for item in raw.get("revocations", []):
            rev = Revocation(item["asset"], int(item["version"]),
                             _parse_time(item["at"]))
            self.revocations[rev.key] = rev

    def _validate_authorization(self):
        for ticket in self.tickets:
            if ticket.vendor not in self.programs:
                raise ManifestError("工单 %s 引用了未登记程序的承包商 %s"
                                    % (ticket.id, ticket.vendor))
            release = self.releases.get((ticket.asset, ticket.asset_version))
            if release is None:
                raise ManifestError("工单 %s 需要的素材 %s@%d 不存在"
                                    % (ticket.id, ticket.asset, ticket.asset_version))
            # 报价底稿归属隔离：其它承包商的素材不得出现在工单授权中。
            # shared 为已批准的共享只读来源；非 shared 素材只允许归属承包商本人。
            if release.vendor != "shared" and release.vendor != ticket.vendor:
                raise ManifestError(
                    "工单 %s 的承包商 %s 无权读取 %s 归属的素材 %s@%d"
                    % (ticket.id, ticket.vendor, release.vendor,
                       ticket.asset, ticket.asset_version))

    def release_for(self, ticket):
        return self.releases[(ticket.asset, ticket.asset_version)]

    def program_for(self, ticket):
        return self.programs[ticket.vendor]

    def is_revoked(self, asset, version):
        return (asset, version) in self.revocations

    def ticket(self, ticket_id, revision):
        for ticket in self.tickets:
            if ticket.id == ticket_id and ticket.revision == revision:
                return ticket
        raise ManifestError("没有工单 %s 修订 %d" % (ticket_id, revision))

    def sha256_file(self, path):
        digest = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
        return digest.hexdigest()


def load_manifest(path):
    path = Path(path).resolve()
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    return Manifest(raw, path.parent.parent)
