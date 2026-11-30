"""检查排版执行文件及素材版本。"""
import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class LayoutInterfaceTest(unittest.TestCase):
    def test_layout_delivers_plain_and_child_modes(self):
        facts = json.loads((ROOT / "data/materials.json").read_text())
        for release in facts["materials"]:
            material = ROOT / release["file"]
            self.assertEqual(hashlib.sha256(material.read_bytes()).hexdigest(), release["sha256"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            program = root / "layout"
            subprocess.run(
                ["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                 str(ROOT / "support/layout.c"), "-o", str(program)],
                check=True, timeout=10,
            )
            for mode in ("direct", "child"):
                destination = root / mode
                destination.mkdir()
                material = ROOT / facts["materials"][0]["file"]
                opts = ["15"] if mode == "child" else []
                result = subprocess.run(
                    [str(program), str(material), str(destination), *opts],
                    capture_output=True, check=True, timeout=4,
                )
                self.assertEqual(result.returncode, 0)
                self.assertEqual((destination / "label.txt").read_text(), material.read_text())
                self.assertEqual((destination / "preview.txt").read_text(), material.read_text())
                self.assertTrue((destination / "layout.log").is_file())


if __name__ == "__main__":
    unittest.main()
