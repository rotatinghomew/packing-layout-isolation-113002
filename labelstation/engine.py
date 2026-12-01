"""排版工位的编排引擎。

把素材确认、隔离执行、成品验收、槽位交付和撤回/取消/恢复串成一条流水线。
所有对外可见的状态变化都经过 StateStore 持久化，所有交付都经过 DeliveryStore
的完整组校验与槽位互斥。
"""
from __future__ import annotations

import json
import os
import shutil
import threading
import time
from pathlib import Path

from . import state as state_mod
from .delivery import DeliveryStore, IncompleteGroup, SlotBusy
from .materials import MaterialRevoked, MaterialStore, MaterialUnavailable
from .state import (Attempt, CANCELLED, DELIVERED, FAILED, REVOKED, RUNNING,
                    UNKNOWN, WAITING, TicketState)
from .supervisor import Supervisor

SANDBOX_EXIT_ENFORCEMENT = 71
DEFAULT_TIMEOUT = 30.0


class Engine:
    def __init__(self, root, manifest, work_root, supervisor=None,
                 timeout=DEFAULT_TIMEOUT, clock=time.time):
        self.root = Path(root).resolve()
        self.manifest = manifest
        self.work_root = Path(work_root).resolve()
        self.work_root.mkdir(parents=True, exist_ok=True)
        self.attempts_root = self.work_root / "attempts"
        self.attempts_root.mkdir(exist_ok=True)
        self.store = state_mod.StateStore(self.work_root)
        self.materials = MaterialStore(self.work_root)
        self.deliveries = DeliveryStore(self.work_root)
        self.supervisor = supervisor or Supervisor(self._python())
        self.timeout = timeout
        self.clock = clock
        self.cancel_events = {}
        self.handles = {}
        self.recover_on_start()

    def _python(self):
        import sys
        return sys.executable

    def _attempt_dir(self, rec, attempt_no):
        path = (self.attempts_root / rec.ticket_id / ("rev%d" % rec.revision)
                / ("attempt-%d" % attempt_no))
        path.mkdir(parents=True, exist_ok=True)
        return path

    # ---------- 工单装载 ----------
    def admit(self, ticket):
        existing = self.store.get(ticket.id, ticket.revision)
        if existing is not None:
            return existing
        rec = TicketState(
            ticket_id=ticket.id, revision=ticket.revision, slot=ticket.slot,
            vendor=ticket.vendor, asset=ticket.asset,
            asset_version=ticket.asset_version, retained=list(ticket.retained))
        return self.store.upsert(rec)

    def admit_all(self):
        for ticket in self.manifest.tickets:
            self.admit(ticket)

    def _fingerprint(self):
        release = None
        return {"materials_sha": {
            "%s@%d" % (r.name, r.version): r.sha256
            for r in self.manifest.releases.values()}}

    # ---------- 恢复 ----------
    def recover_on_start(self):
        """重启后把无法确认结果的运行中尝试标记为 UNKNOWN。"""
        for rec in self.store.all():
            for attempt in rec.attempts:
                if attempt.state == RUNNING and not self._pid_alive(attempt.pid):
                    attempt.state = UNKNOWN
                    attempt.note = "服务重启，进程已不存在，结果未知"
                    rec.state = UNKNOWN
                    self.store.upsert(rec)
                elif attempt.state == RUNNING and self._pid_alive(attempt.pid):
                    # 进程仍是本服务的孤儿：不能让它继续在后台写。
                    self._terminate(attempt)
                    attempt.state = UNKNOWN
                    attempt.note = "服务重启接管，终止无法确认归属的旧进程"
                    rec.state = UNKNOWN
                    self.store.upsert(rec)

    @staticmethod
    def _pid_alive(pid):
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    # ---------- 单工单调度 ----------
    def run_once(self, ticket_id, revision, delay_ms=None):
        rec = self.store.require(ticket_id, revision)
        ticket = self.manifest.ticket(ticket_id, revision)
        if rec.state in (CANCELLED, REVOKED):
            return rec
        if self.manifest.is_revoked(rec.asset, rec.asset_version):
            self._apply_revocation(rec, "素材版本在执行前被撤回")
            return rec
        # 槽位被更新的修订占用时，旧修订不再启动。
        if self._superseded(rec):
            rec.note = "槽位已有更新修订，本修订让位"
            self.store.upsert(rec)
            return rec

        release = self.manifest.release_for(ticket)
        try:
            if not rec.material_confirmed:
                blob = self.materials.confirm(
                    release, self.manifest.is_revoked(release.name,
                                                       release.version))
                rec.material_confirmed = True
                rec.material_blob = blob
                rec.state = WAITING
                self.store.upsert(rec)
        except MaterialRevoked:
            self._apply_revocation(rec, "素材确认时发现版本已撤回")
            return rec
        except MaterialUnavailable as exc:
            rec.note = "等待素材版本确认: %s" % exc
            self.store.upsert(rec)
            return rec  # 等待，不失败

        return self._execute(rec, ticket, delay_ms)

    def _superseded(self, rec):
        for other in self.store.by_slot(rec.slot):
            if (other.ticket_id == rec.ticket_id and other.revision > rec.revision
                    and other.state not in (CANCELLED,)):
                return True
        return False

    def _execute(self, rec, ticket, delay_ms=None):
        program = self.manifest.program_for(ticket)
        attempt_no = len(rec.attempts) + 1
        attempt_dir = self._attempt_dir(rec, attempt_no)
        work_dir = attempt_dir / "work"
        input_dir = attempt_dir / "input"
        retained_dir = attempt_dir / "retained"
        for path in (work_dir, input_dir, retained_dir):
            path.mkdir(parents=True, exist_ok=True)
        material = self.materials.stage_private_copy(rec.material_blob, input_dir)

        # 工单要求保留的目录在私有工作空间内创建，沙箱内可写但与其它工单隔离。
        retained_paths = []
        for name in rec.retained:
            path = work_dir / name
            path.mkdir(parents=True, exist_ok=True)
            retained_paths.append(str(path))

        ro_dirs, rw_dirs = self._sandbox_paths(program, material, work_dir,
                                               retained_paths, input_dir)
        argv = [str(material), str(work_dir)]
        if delay_ms is not None and program.delay_argument:
            argv.append(str(int(delay_ms)))
        deadline = self.clock() + self.timeout
        config = {
            "ro_dirs": ro_dirs, "rw_dirs": rw_dirs,
            "program": str(program.program),
            "interpreter": list(program.interpreter),
            "material": str(material), "work_dir": str(work_dir),
            "argv": argv, "retained": retained_paths,
            "safe_path": os.environ.get("PATH", "/usr/bin:/bin"),
        }
        config_path = attempt_dir / "runner.json"
        with open(config_path, "w", encoding="utf-8") as fh:
            json.dump(config, fh, ensure_ascii=False, indent=1)

        cancel = threading.Event()
        self.cancel_events[rec.key] = cancel
        try:
            handle = self.supervisor.start(config_path, work_dir)
        except Exception as exc:  # 启动失败：隔离尚未生效，按失败处理
            rec.state = FAILED
            rec.note = "沙箱进程启动失败: %s" % exc
            self.store.upsert(rec)
            return rec
        self.handles[rec.key] = handle

        attempt = Attempt(
            attempt_no=attempt_no, pid=handle.pid,
            process_group=handle.pgid,
            work_dir=str(attempt_dir), started_at=self.clock(),
            deadline=deadline)
        rec.attempts.append(attempt)
        rec.state = RUNNING
        self.store.upsert(rec)

        try:
            result = self.supervisor.wait(handle, deadline, cancel)
        finally:
            self.handles.pop(rec.key, None)
        attempt.ended_at = self.clock()
        attempt.exit_code = result.exit_code
        attempt.signal = result.signal
        attempt.note = (("timeout; " if result.timed_out else "")
                        + result.stderr[-400:])
        self._finalize(rec, ticket, program, attempt, result)
        return rec

    def _sandbox_paths(self, program, material, work_dir, retained_paths,
                       input_dir):
        import sys
        project_root = Path(__file__).resolve().parent.parent
        ro = set()
        # 只纳入 Python 解释器自带的标准库/站点包目录，绝不把项目根整体授权。
        stdlib_roots = {
            Path(os.__file__).resolve().parent,
            Path(os.__file__).resolve().parent / "lib-dynload",
            Path(sys.prefix).resolve(),
            Path(sys.executable).resolve().parent,
        }
        for path in sys.path:
            candidate = Path(path).resolve() if path else None
            if candidate is None or not candidate.is_dir() \
                    or str(candidate).endswith(".zip"):
                continue
            # 仅当该 sys.path 条目属于解释器运行时目录时才授权，
            # 项目根（含报价底稿、其它工单资料）因此不会进入授权集。
            if any(candidate == root or root in candidate.parents
                   for root in stdlib_roots):
                ro.add(str(candidate))
        ro |= {str(p) for p in stdlib_roots if p.is_dir()}
        # runner 自身包目录（runpy 执行承包商程序所需的最小集合）
        ro.add(str(Path(__file__).resolve().parent))
        # 承包商程序所在目录（可能是 support/ 或测试夹具目录），不含仓内其它资料
        ro.add(str(program.program.parent.resolve()))
        # 本次工单私有的素材 input 目录
        ro.add(str(Path(input_dir).resolve()))
        ro = {p for p in ro if Path(p).is_dir()
              and Path(p) != project_root}
        rw = {str(work_dir.resolve())}
        for path in retained_paths:
            rw.add(str(Path(path).resolve()))
        return sorted(ro), sorted(rw)

    def _finalize(self, rec, ticket, program, attempt, result):
        work_dir = Path(attempt.work_dir) / "work"
        if result.sandbox_error:
            attempt.state = FAILED
            rec.state = FAILED
            rec.note = "隔离无法确认生效，已中止（未降级运行）"
            self.store.upsert(rec)
            return
        # 取消由当班人员显式触发：终态保持 CANCELLED，不被失败判定覆盖。
        event = self.cancel_events.get(rec.key)
        if event is not None and event.is_set():
            attempt.state = CANCELLED
            rec.state = CANCELLED
            rec.note = "当班人员取消，进程组已确认清理"
            self.store.upsert(rec)
            return
        if result.timed_out:
            attempt.state = FAILED
            rec.state = FAILED
            rec.note = "超时，进程组已清理"
            self.store.upsert(rec)
            return
        if result.signal is not None:
            attempt.state = FAILED
            rec.state = FAILED
            rec.note = "进程异常终止 signal=%s" % result.signal
            self.store.upsert(rec)
            return
        if not result.quiescent:
            attempt.state = FAILED
            rec.state = FAILED
            rec.note = "仍有后代进程活动，拒绝宣布完成"
            self.store.upsert(rec)
            return
        try:
            files = self.deliveries.validate_group(
                work_dir, program.output_group, program.internal_files)
        except IncompleteGroup as exc:
            attempt.state = FAILED
            rec.state = FAILED
            rec.note = str(exc)
            self.store.upsert(rec)
            return
        try:
            delivery_dir = self.deliveries.publish(
                slot=rec.slot, ticket_id=rec.ticket_id, revision=rec.revision,
                work_dir=work_dir, output_group=program.output_group,
                internal_files=program.internal_files,
                manifest_fingerprint=self._fingerprint())
        except SlotBusy as exc:
            attempt.state = FAILED
            rec.state = FAILED
            rec.note = "槽位竞争失败: %s" % exc
            self.store.upsert(rec)
            return
        attempt.delivered = True
        attempt.delivery_dir = str(delivery_dir)
        attempt.outputs = {name: self._hash(work_dir / name) for name in files}
        attempt.state = DELIVERED
        rec.state = DELIVERED
        rec.delivery_dir = str(delivery_dir)
        rec.delivered_at = self.clock()
        rec.note = "完整成品组已交付"
        self.store.upsert(rec)

    @staticmethod
    def _hash(path):
        import hashlib
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()

    # ---------- 撤回 ----------
    def apply_revocations(self):
        changed = []
        revoked_keys = set(self.manifest.revocations)
        for rec in self.store.all():
            key = (rec.asset, rec.asset_version)
            if key in revoked_keys and rec.state != REVOKED:
                self._apply_revocation(rec, "素材版本 %s 被撤回" % (key,))
                changed.append(rec)
        return changed

    def _apply_revocation(self, rec, reason):
        # 运行中的尝试先停，且确认进程退出后才改状态。
        for attempt in rec.running_attempts():
            self._terminate(attempt)
            attempt.state = REVOKED
        previous = self.deliveries.stop_delivery(rec.slot)
        rec.state = REVOKED
        rec.note = reason
        if previous is not None:
            rec.note += "；已停止交付 %s" % previous
        self.store.upsert(rec)

    # ---------- 取消 / 换版 ----------
    def cancel(self, ticket_id, revision):
        rec = self.store.require(ticket_id, revision)
        event = self.cancel_events.get(rec.key)
        if event is not None:
            event.set()
        handle = self.handles.get(rec.key)
        if handle is not None:
            self.supervisor.kill(handle)
        for attempt in rec.running_attempts():
            self._terminate(attempt)
            attempt.state = CANCELLED
        if rec.state in (RUNNING, WAITING, UNKNOWN, FAILED, REVOKED):
            rec.state = CANCELLED
        rec.note = "当班人员取消"
        self.store.upsert(rec)
        return rec

    def replace_revision(self, ticket_id, old_revision, new_ticket):
        """换版：取消旧修订（清理其私有空间），新修订独立继续。"""
        old = self.store.require(ticket_id, old_revision)
        self.cancel(ticket_id, old_revision)
        new_rec = self.admit(new_ticket)
        # 旧修订的清理只碰它自己的 attempt 目录，绝不触及新修订路径。
        for attempt in old.attempts:
            self._safe_rmtree(attempt.work_dir)
        return old, new_rec

    def cleanup(self, ticket_id, revision):
        """释放工单私有工作空间；交付区成品保留，返回是否可重开槽位。"""
        rec = self.store.require(ticket_id, revision)
        for attempt in rec.attempts:
            if attempt.state == state_mod.RUNNING:
                raise RuntimeError("进程未确认退出，不能清理")
        for attempt in rec.attempts:
            self._safe_rmtree(attempt.work_dir)
        return not self._slot_still_occupied(rec.slot)

    def _slot_still_occupied(self, slot):
        for rec in self.store.by_slot(slot):
            if rec.state == RUNNING:
                return True
            if any(a.state == RUNNING for a in rec.attempts):
                return True
        return False

    # ---------- 查看 ----------
    def status(self):
        rows = []
        for rec in self.store.all():
            current = self.deliveries.current_delivery(rec.slot)
            rows.append({
                "ticket": rec.ticket_id, "revision": rec.revision,
                "slot": rec.slot, "state": rec.state,
                "material_confirmed": rec.material_confirmed,
                "attempts": len(rec.attempts),
                "running": [a.attempt_no for a in rec.running_attempts()],
                "delivered": rec.delivery_dir,
                "current_for_slot": str(current) if current else None,
                "retained": rec.retained, "note": rec.note,
            })
        return rows

    def delivered_groups(self):
        out = []
        for path in self.deliveries.all_deliveries():
            with open(path / "delivery.json", encoding="utf-8") as fh:
                out.append(json.load(fh))
        return out

    def _terminate(self, attempt):
        try:
            pgid = attempt.process_group
            os.killpg(pgid, 15)
        except ProcessLookupError:
            return
        from .supervisor import wait_group_quiescent
        if not wait_group_quiescent(attempt.process_group):
            try:
                os.killpg(attempt.process_group, 9)
            except ProcessLookupError:
                pass
            wait_group_quiescent(attempt.process_group)

    @staticmethod
    def _safe_rmtree(path):
        if path and Path(path).exists():
            shutil.rmtree(path, ignore_errors=True)
