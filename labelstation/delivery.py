"""成品分组的验收与交付。

规则（与生产组约定一致）：
- 只接收完整成品组（output_group 的全部成员都存在且为普通文件、内容非空）；
  内部调试文件（internal_files）不影响验收，但随工作空间保留备查；
- 同一槽位同时只允许一个尝试交付，用文件锁互斥，并行重试抢不到锁即失败；
- 交付是“暂存目录 -> 原子 rename 成版本化目录”的单步动作，半成品绝不会出现在
  交付区；当前可领指针只在 rename 成功后更新；
- 撤回时删除“可领指针”即停止交付，已被实际领取的记录保留可追查；
- 每个工单修订使用独立目录树，撤回旧工单的清理不会碰到新修订的成品。
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import shutil
import time
from pathlib import Path


class DeliveryError(RuntimeError):
    pass


class IncompleteGroup(DeliveryError):
    pass


class SlotBusy(DeliveryError):
    pass


class DeliveryStore:
    def __init__(self, base_dir):
        self.base = Path(base_dir)
        self.deliveries = self.base / "deliveries"
        self.staging = self.base / "staging"
        self.locks = self.base / "locks"
        for path in (self.deliveries, self.staging, self.locks):
            path.mkdir(parents=True, exist_ok=True)

    def slot_dir(self, slot):
        return self.deliveries / slot

    def revision_dir(self, slot, ticket_id, revision):
        return self.slot_dir(slot) / ticket_id / ("rev%d" % revision)

    @contextlib.contextmanager
    def slot_lock(self, slot):
        lock_path = self.locks / (slot.replace("/", "_") + ".lock")
        lock_path.touch(exist_ok=True)
        with open(lock_path, "r+") as fh:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise SlotBusy("槽位 %s 正由另一次尝试占用" % slot) from exc
            yield

    def validate_group(self, work_dir, output_group, internal_files):
        work = Path(work_dir)
        missing, bad = [], []
        for name in output_group:
            path = work / name
            if not path.is_file():
                missing.append(name)
            elif path.stat().st_size == 0:
                bad.append(name)
        if missing or bad:
            raise IncompleteGroup(
                "成品组不完整：缺失=%s 空文件=%s" % (missing, bad))
        # 成品组之外的普通文件视为内部文件；声明的 internal_files 必须存在性不做要求。
        present = {p.name for p in work.iterdir() if p.is_file()}
        group = set(output_group)
        extra = sorted(present - group)
        undeclared = sorted(set(extra) - set(internal_files))
        if undeclared:
            raise IncompleteGroup("工作空间出现未声明文件: %s" % undeclared)
        return sorted(present)

    def publish(self, *, slot, ticket_id, revision, work_dir, output_group,
                internal_files, manifest_fingerprint):
        """验收并原子交付。返回交付目录路径；槽位被占用时抛 SlotBusy。"""
        files = self.validate_group(work_dir, output_group, internal_files)
        target_dir = self.revision_dir(slot, ticket_id, revision)
        target_dir.parent.mkdir(parents=True, exist_ok=True)
        stage = self.staging / ("%s-%s-rev%d-%d"
                                % (slot, ticket_id, revision, os.getpid()))
        if stage.exists():
            shutil.rmtree(stage)
        stage.mkdir(parents=True)
        try:
            for name in files:
                shutil.copy2(Path(work_dir) / name, stage / name)
            manifest = {
                "slot": slot, "ticket_id": ticket_id, "revision": revision,
                "output_group": list(output_group),
                "internal_files": list(internal_files),
                "files": sorted(files),
                "manifest_fingerprint": manifest_fingerprint,
                "delivered_at": time.time(),
            }
            with open(stage / "delivery.json", "w", encoding="utf-8") as fh:
                json.dump(manifest, fh, ensure_ascii=False, indent=1)
            with self.slot_lock(slot):
                # 原子替换该修订的交付目录（不同修订路径不同，互不影响）。
                tmp_target = target_dir.with_name(target_dir.name + ".new")
                if tmp_target.exists():
                    shutil.rmtree(tmp_target)
                os.rename(stage, tmp_target)
                if target_dir.exists():
                    shutil.rmtree(target_dir)
                os.rename(tmp_target, target_dir)
                self._set_current(slot, target_dir)
            return target_dir
        finally:
            if stage.exists():
                shutil.rmtree(stage)

    def _current_pointer(self, slot):
        return self.slot_dir(slot) / "CURRENT"

    def _set_current(self, slot, target_dir):
        pointer = self._current_pointer(slot)
        pointer.parent.mkdir(parents=True, exist_ok=True)
        tmp = pointer.with_name("CURRENT.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(str(target_dir.relative_to(self.base)) + "\n")
        os.replace(tmp, pointer)

    def current_delivery(self, slot):
        pointer = self._current_pointer(slot)
        if not pointer.is_file():
            return None
        rel = pointer.read_text(encoding="utf-8").strip()
        path = self.base / rel
        return path if path.is_dir() else None

    def stop_delivery(self, slot):
        """撤回/换版时停止当前可领成品；返回被停发的交付目录（若有）。"""
        with self.slot_lock(slot):
            previous = self.current_delivery(slot)
            pointer = self._current_pointer(slot)
            if pointer.exists():
                pointer.unlink()
            return previous

    def all_deliveries(self):
        result = []
        if not self.deliveries.exists():
            return result
        for slot_dir in sorted(self.deliveries.iterdir()):
            if not slot_dir.is_dir():
                continue
            for ticket_dir in sorted(slot_dir.iterdir()):
                if not ticket_dir.is_dir():
                    continue
                for rev_dir in sorted(ticket_dir.iterdir()):
                    if rev_dir.is_dir() and (rev_dir / "delivery.json").is_file():
                        result.append(rev_dir)
        return result
