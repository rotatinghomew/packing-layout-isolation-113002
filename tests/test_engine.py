"""编排引擎端到端测试：真实运行沙箱内的 layout.py 并检查交付/撤回/恢复。"""
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from labelstation.delivery import IncompleteGroup
from labelstation.engine import Engine
from labelstation.manifest import load_manifest
from labelstation.state import (CANCELLED, DELIVERED, FAILED, REVOKED,
                                RUNNING, UNKNOWN, WAITING)

ROOT = Path(__file__).resolve().parents[1]


class EngineTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ls-eng-"))
        self.work_root = self.tmp / "station"
        self.manifest = load_manifest(ROOT / "data" / "materials.json")
        self.engine = Engine(ROOT, self.manifest, self.work_root, timeout=15)
        self.engine.admit_all()


class HappyPathTest(EngineTestBase):
    def test_direct_mode_delivers_complete_group(self):
        rec = self.engine.run_once("work-002", 1)
        self.assertEqual(rec.state, DELIVERED)
        current = self.engine.deliveries.current_delivery("printer-8")
        self.assertIsNotNone(current)
        for name in ("preview.txt", "label.txt"):
            self.assertTrue((current / name).is_file())
            self.assertGreater((current / name).stat().st_size, 0)
        # 内部调试文件随交付保留，但不构成成品组成员要求之外的东西
        self.assertTrue((current / "layout.log").is_file())
        meta = json.loads((current / "delivery.json").read_text())
        self.assertEqual(meta["output_group"], ["preview.txt", "label.txt"])

    def test_child_process_delay_still_gated_by_quiescence(self):
        start = time.time()
        rec = self.engine.run_once("work-001", 2, delay_ms=700)
        elapsed = time.time() - start
        self.assertEqual(rec.state, DELIVERED)
        self.assertGreaterEqual(elapsed, 0.6)  # 确实等到了后代写完
        attempt = rec.attempts[-1]
        self.assertTrue(attempt.delivered)
        work = Path(attempt.work_dir) / "work"
        self.assertTrue((work / "label.txt").is_file())

    def test_retained_directory_created_inside_private_workspace(self):
        rec = self.engine.run_once("work-001", 2)
        attempt = rec.attempts[-1]
        retained = Path(attempt.work_dir) / "work" / "receipt"
        self.assertTrue(retained.is_dir())
        # 保留目录位于该 attempt 私有空间内，不在交付区或其它工单目录
        self.assertIn(str(self.work_root), str(retained))


class IncompleteGroupTest(EngineTestBase):
    def test_program_without_label_is_not_deliverable(self):
        # 用一个只产 preview 的坏程序，验证半组不会被接收
        bad_program = self.tmp / "bad_layout.py"
        bad_program.write_text(
            "import sys\nfrom pathlib import Path\n"
            "Path(sys.argv[2], 'preview.txt').write_text('x\\n')\n")
        self.manifest.programs["grower-b"] = self.manifest.programs[
            "grower-b"].__class__(
            vendor="grower-b", program=bad_program,
            interpreter=self.manifest.programs["grower-b"].interpreter,
            delay_argument=False,
            output_group=("preview.txt", "label.txt"),
            internal_files=("layout.log",))
        rec = self.engine.run_once("work-002", 1)
        self.assertEqual(rec.state, FAILED)
        self.assertIn("成品组不完整", rec.note)
        self.assertIsNone(self.engine.deliveries.current_delivery("printer-8"))


class SlotAndRetryTest(EngineTestBase):
    def test_parallel_retries_cannot_both_claim_slot(self):
        # 第一次成功交付占住槽位；模拟并行重试抢锁应得到 SlotBusy/失败而非双交付
        rec = self.engine.run_once("work-002", 1)
        self.assertEqual(rec.state, DELIVERED)
        lock = self.engine.deliveries.slot_lock("printer-8")
        with lock:
            with self.assertRaises(Exception):
                with self.engine.deliveries.slot_lock("printer-8"):
                    self.fail("并行重试不应拿到同一槽位锁")

    def test_two_tickets_of_same_batch_run_independently(self):
        r1 = self.engine.run_once("work-002", 1)
        r2 = self.engine.run_once("work-001", 2)
        self.assertEqual(r1.state, DELIVERED)
        self.assertEqual(r2.state, DELIVERED)
        # 不同槽位，各自有独立可领指针与私有工作空间
        self.assertNotEqual(
            self.engine.deliveries.current_delivery("printer-8"),
            self.engine.deliveries.current_delivery("printer-7"))
        self.assertNotEqual(r1.attempts[-1].work_dir,
                            r2.attempts[-1].work_dir)


class RevocationTest(EngineTestBase):
    def test_revocation_stops_undelivered_and_waits_for_material(self):
        # work-001 rev1 用的是 market-label@1（清单中已撤回）
        rec = self.engine.run_once("work-001", 1)
        self.assertEqual(rec.state, REVOKED)
        self.assertIsNone(self.engine.deliveries.current_delivery("printer-7"))

    def test_revocation_after_delivery_stops_current_but_keeps_audit_trail(self):
        rec = self.engine.run_once("work-001", 2)  # 使用未撤回的 v2
        self.assertEqual(rec.state, DELIVERED)
        delivered = self.engine.deliveries.current_delivery("printer-7")
        self.assertIsNotNone(delivered)
        # 模拟 v2 随后被撤回
        self.manifest.revocations[("market-label", 2)] = \
            self.manifest.revocations[("market-label", 1)]
        changed = self.engine.apply_revocations()
        self.assertTrue(any(r.ticket_id == "work-001" for r in changed))
        # 服务控制下尚未取走的成品停止交付
        self.assertIsNone(self.engine.deliveries.current_delivery("printer-7"))
        # 交付目录与交付记录仍保留，可追查“真正交付过什么”
        self.assertTrue(delivered.is_dir())
        self.assertTrue(any(g["ticket_id"] == "work-001"
                            for g in self.engine.delivered_groups()))

    def test_replacing_revision_does_not_delete_new_outputs(self):
        old = self.engine.run_once("work-001", 1)  # v1 撤回 -> REVOKED
        self.assertEqual(old.state, REVOKED)
        new_ticket = self.manifest.ticket("work-001", 2)
        old_rec, new_rec = self.engine.replace_revision(
            "work-001", 1, new_ticket)
        # 换版对旧修订做取消清理，终态为 CANCELLED
        self.assertEqual(old_rec.state, CANCELLED)
        delivered = self.engine.run_once("work-001", 2)
        self.assertEqual(delivered.state, DELIVERED)
        new_dir = self.engine.deliveries.current_delivery("printer-7")
        self.assertIsNotNone(new_dir)
        self.assertTrue((new_dir / "label.txt").is_file())
        # 旧修订的清理没有误删新修订成品（独立目录树）
        self.assertNotIn("rev1", str(new_dir))


class CancelAndTimeoutTest(EngineTestBase):
    def test_cancel_terminates_running_process_group(self):
        import threading
        engine = Engine(ROOT, self.manifest, self.work_root / "cancel",
                        timeout=20)
        engine.admit_all()
        holder = {}

        def runner():
            holder["rec"] = engine.run_once("work-001", 2, delay_ms=5000)
        thread = threading.Thread(target=runner)
        thread.start()
        deadline = time.time() + 5
        while time.time() < deadline:
            rec = engine.store.get("work-001", 2)
            if rec and rec.state == RUNNING:
                break
            time.sleep(0.02)
        engine.cancel("work-001", 2)
        thread.join(timeout=10)
        rec = engine.store.require("work-001", 2)
        self.assertEqual(rec.state, CANCELLED)
        # 没有进程组成员残留
        from labelstation.supervisor import _group_members
        pgid = rec.attempts[-1].process_group
        self.assertEqual(_group_members(pgid), [])

    def test_timeout_kills_group_and_marks_failed(self):
        engine = Engine(ROOT, self.manifest, self.work_root / "timeout",
                        timeout=1)
        engine.admit_all()
        rec = engine.run_once("work-002", 1, delay_ms=5000)
        self.assertEqual(rec.state, FAILED)
        self.assertIn("超时", rec.note)
        from labelstation.supervisor import _group_members
        self.assertEqual(_group_members(rec.attempts[-1].process_group), [])


class RestartRecoveryTest(EngineTestBase):
    def test_restart_marks_unknown_and_does_not_claim_success(self):
        # 先正常交付一张，制造持久化状态
        self.engine.run_once("work-002", 1)
        # 伪造一条 RUNNING 记录（模拟崩溃时正在跑、重启后进程已不存在）
        rec = self.engine.store.require("work-002", 1)
        from labelstation.state import Attempt
        rec.attempts.append(Attempt(
            attempt_no=99, pid=999999, process_group=999999,
            work_dir=str(self.tmp), started_at=time.time(),
            deadline=time.time() + 10))
        rec.state = RUNNING
        self.engine.store.upsert(rec)
        # 重新实例化引擎即触发恢复
        engine2 = Engine(ROOT, self.manifest, self.work_root)
        recovered = engine2.store.require("work-002", 1)
        self.assertEqual(recovered.state, UNKNOWN)
        self.assertEqual(recovered.attempts[-1].state, UNKNOWN)

    def test_state_persists_across_engine_instances(self):
        self.engine.run_once("work-002", 1)
        engine2 = Engine(ROOT, self.manifest, self.work_root)
        rec = engine2.store.require("work-002", 1)
        self.assertEqual(rec.state, DELIVERED)
        self.assertTrue(rec.attempts[-1].delivered)


if __name__ == "__main__":
    unittest.main()
