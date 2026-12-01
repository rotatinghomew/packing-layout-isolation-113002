"""用对抗性承包商程序验证隔离在真实交付流水线中的效果。"""
import tempfile
import unittest
from pathlib import Path

from labelstation.engine import Engine
from labelstation.manifest import ProgramSpec, load_manifest
from labelstation.state import DELIVERED, FAILED

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def _spec(vendor, script):
    return ProgramSpec(
        vendor=vendor, program=FIXTURES / script,
        interpreter=("python3",), delay_argument=False,
        output_group=("preview.txt", "label.txt"),
        internal_files=("layout.log",))


class AdversarialFlowTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ls-adv-"))
        self.work_root = self.tmp / "station"
        self.manifest = load_manifest(ROOT / "data" / "materials.json")
        self.engine = Engine(ROOT, self.manifest, self.work_root, timeout=15)
        self.engine.admit_all()

    def test_file_escapes_blocked_but_valid_group_still_delivers(self):
        self.manifest.programs["grower-b"] = _spec(
            "grower-b", "adversarial_layout.py")
        rec = self.engine.run_once("work-002", 1)
        self.assertEqual(rec.state, DELIVERED)
        attempt = rec.attempts[-1]
        log = (Path(attempt.work_dir) / "work" / "layout.log").read_text()
        self.assertIn("read_quote:BLOCKED", log)
        self.assertIn("read_passwd:BLOCKED", log)
        self.assertIn("write_outside:BLOCKED", log)
        self.assertNotIn("NOT_BLOCKED", log)
        # 越界写没有留下任何文件
        self.assertFalse(Path("/tmp/.adversarial-evidence").exists())

    def test_network_attempt_kills_process_and_blocks_delivery(self):
        self.manifest.programs["grower-b"] = _spec(
            "grower-b", "network_layout.py")
        rec = self.engine.run_once("work-002", 1)
        self.assertEqual(rec.state, FAILED)
        attempt = rec.attempts[-1]
        # seccomp 杀死（SIGSYS=31），没有交付
        self.assertEqual(attempt.signal, 31)
        self.assertFalse(attempt.delivered)
        self.assertIsNone(
            self.engine.deliveries.current_delivery("printer-8"))
        # 半成品 label 不存在（程序在写它之前被杀）
        self.assertFalse(
            (Path(attempt.work_dir) / "work" / "label.txt").exists())


if __name__ == "__main__":
    unittest.main()
