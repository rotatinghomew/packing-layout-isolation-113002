"""工位的持久化状态机与崩溃恢复。

每个工单修订（ticket id + revision）维护一条状态记录，状态迁移通过
“追加日志 + 原子替换状态文件”持久化。进程重启后从日志重建，状态未知的
尝试按 UNKNOWN 处理，绝不冒充成功。

状态：
  WAITING   排队中，素材版本尚未确认或等待槽位
  RUNNING   存在已启动、尚未确认结束的尝试
  DELIVERED 完整成品组已实际交付（可被后续撤回打回 REVOKED）
  FAILED    尝试结束但未产出完整成品组
  CANCELLED 当班人员取消
  REVOKED   所用素材版本被撤回且成品停止交付
  UNKNOWN   进程退出/重启时尝试结果无法确认
"""
from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass, field, asdict
from pathlib import Path

WAITING = "WAITING"
RUNNING = "RUNNING"
DELIVERED = "DELIVERED"
FAILED = "FAILED"
CANCELLED = "CANCELLED"
REVOKED = "REVOKED"
UNKNOWN = "UNKNOWN"

TERMINAL = {FAILED, CANCELLED, REVOKED}
DELIVERY_STATES = {DELIVERED, REVOKED}


@dataclass
class Attempt:
    attempt_no: int
    pid: int
    process_group: int
    work_dir: str
    started_at: float
    deadline: float
    state: str = RUNNING
    ended_at: float | None = None
    exit_code: int | None = None
    signal: int | None = None
    delivered: bool = False
    delivery_dir: str | None = None
    outputs: dict = field(default_factory=dict)
    note: str = ""

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, data):
        return cls(**data)


@dataclass
class TicketState:
    ticket_id: str
    revision: int
    slot: str
    vendor: str
    asset: str
    asset_version: int
    retained: list
    state: str = WAITING
    material_confirmed: bool = False
    material_blob: str | None = None      # 确认后的内容寻址 blob 名
    attempts: list = field(default_factory=list)
    delivery_dir: str | None = None
    delivered_at: float | None = None
    updated_at: float = field(default_factory=time.time)
    note: str = ""

    @property
    def key(self):
        return (self.ticket_id, self.revision)

    def latest_attempt(self):
        return self.attempts[-1] if self.attempts else None

    def running_attempts(self):
        return [a for a in self.attempts if a.state == RUNNING]

    def to_dict(self):
        data = asdict(self)
        data["attempts"] = [a.to_dict() for a in self.attempts]
        return data

    @classmethod
    def from_dict(cls, data):
        data = dict(data)
        data["attempts"] = [Attempt.from_dict(a) for a in data.get("attempts", [])]
        return cls(**data)


class StateStore:
    def __init__(self, base_dir):
        self.base = Path(base_dir)
        self.state_dir = self.base / "state"
        self.journal = self.state_dir / "events.log"
        self.snapshot = self.state_dir / "snapshot.json"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._records = {}
        self._load()

    # ---------- 持久化 ----------
    def _load(self):
        if self.snapshot.exists():
            with open(self.snapshot, encoding="utf-8") as fh:
                for row in json.load(fh):
                    rec = TicketState.from_dict(row)
                    self._records[rec.key] = rec
        if self.journal.exists():
            with open(self.journal, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        self._apply_event(json.loads(line))

    def _apply_event(self, event):
        if event["type"] == "upsert":
            rec = TicketState.from_dict(event["state"])
            self._records[rec.key] = rec
        elif event["type"] == "remove":
            self._records.pop((event["ticket_id"], event["revision"]), None)

    def _append_event(self, event):
        event = dict(event)
        event["ts"] = time.time()
        with open(self.journal, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    def _persist(self, rec):
        self._append_event({"type": "upsert", "state": rec.to_dict()})
        data = [r.to_dict() for r in self._records.values()]
        fd, tmp = tempfile.mkstemp(dir=self.state_dir, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=1)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.snapshot)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # ---------- 查询 ----------
    def all(self):
        return list(self._records.values())

    def get(self, ticket_id, revision):
        return self._records.get((ticket_id, revision))

    def require(self, ticket_id, revision):
        rec = self._records[(ticket_id, revision)]
        return rec

    def by_slot(self, slot):
        return [r for r in self._records.values() if r.slot == slot]

    # ---------- 变更 ----------
    def upsert(self, rec):
        rec.updated_at = time.time()
        self._records[rec.key] = rec
        self._persist(rec)
        return rec

    def remove(self, ticket_id, revision):
        self._records.pop((ticket_id, revision), None)
        self._append_event({"type": "remove", "ticket_id": ticket_id,
                            "revision": revision})
        data = [r.to_dict() for r in self._records.values()]
        fd, tmp = tempfile.mkstemp(dir=self.state_dir, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=1)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.snapshot)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
