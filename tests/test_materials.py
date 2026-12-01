"""素材版本确认、哈希校验、撤回等待与授权边界测试。"""
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from labelstation.manifest import (Manifest, ManifestError, load_manifest)
from labelstation.materials import (MaterialRevoked, MaterialStore,
                                    MaterialUnavailable)

ROOT = Path(__file__).resolve().parents[1]


class ManifestTest(unittest.TestCase):
    def setUp(self):
        self.manifest = load_manifest(ROOT / "data" / "materials.json")

    def test_release_and_program_resolution(self):
        ticket = self.manifest.ticket("work-001", 1)
        release = self.manifest.release_for(ticket)
        self.assertEqual((release.name, release.version), ("market-label", 1))
        program = self.manifest.program_for(ticket)
        self.assertTrue(program.program.is_file())
        self.assertEqual(program.output_group, ("preview.txt", "label.txt"))

    def test_revocation_indexed_by_version(self):
        self.assertTrue(self.manifest.is_revoked("market-label", 1))
        self.assertFalse(self.manifest.is_revoked("market-label", 2))

    def test_other_vendor_quote_material_forbidden(self):
        # 未登记程序的承包商不得引用归属 grower-b 的报价底稿
        raw = json.loads((ROOT / "data" / "materials.json").read_text())
        raw["tickets"] = [{
            "id": "work-x", "revision": 1, "vendor": "grower-c",
            "slot": "printer-9", "asset": "internal-prices",
            "asset_version": 1, "retained": []}]
        with self.assertRaises(ManifestError):
            Manifest(raw, ROOT)

    def test_owner_vendor_may_use_own_quote_material(self):
        # 归属承包商本人可以使用自己的报价底稿（授权边界内）
        raw = json.loads((ROOT / "data" / "materials.json").read_text())
        raw["tickets"] = [{
            "id": "work-y", "revision": 1, "vendor": "grower-b",
            "slot": "printer-9", "asset": "internal-prices",
            "asset_version": 1, "retained": []}]
        manifest = Manifest(raw, ROOT)
        ticket = manifest.ticket("work-y", 1)
        self.assertEqual(manifest.release_for(ticket).name,
                         "internal-prices")


class MaterialStoreTest(unittest.TestCase):
    def setUp(self):
        self.manifest = load_manifest(ROOT / "data" / "materials.json")
        self.tmp = Path(tempfile.mkdtemp(prefix="ls-mat-"))
        self.store = MaterialStore(self.tmp)
        self.release = self.manifest.releases[("market-label", 1)]

    def test_confirm_hashes_and_freezes_blob(self):
        blob = self.store.confirm(self.release, revoked=False)
        self.assertEqual(blob, self.release.sha256)
        self.assertTrue(self.store.is_confirmed(self.release.sha256))

    def test_path_content_swapped_waits_not_fails(self):
        # 模拟排队期间共享路径被换成不同字节：哈希不符 -> MaterialUnavailable（等待）
        swapped = self.tmp / "swapped"
        swapped.write_text("完全不同的字节内容\n")
        rel = self.release.__class__(
            vendor=self.release.vendor, name=self.release.name,
            version=self.release.version, path=swapped,
            sha256=self.release.sha256)
        with self.assertRaises(MaterialUnavailable):
            self.store.confirm(rel, revoked=False)
        # 没有任何半成品 blob 留下
        self.assertEqual(list(self.store.blobs.iterdir()), [])

    def test_missing_path_means_wait(self):
        rel = self.release.__class__(
            vendor=self.release.vendor, name=self.release.name,
            version=99, path=self.tmp / "nope", sha256=self.release.sha256)
        with self.assertRaises(MaterialUnavailable):
            self.store.confirm(rel, revoked=False)

    def test_revoked_version_cannot_be_newly_confirmed(self):
        with self.assertRaises(MaterialRevoked):
            self.store.confirm(self.release, revoked=True)

    def test_revoked_after_confirm_keeps_blob_for_audit(self):
        blob = self.store.confirm(self.release, revoked=False)
        # 撤回后已固化的 blob 仍在，供已领取记录追查
        self.assertTrue((self.store.blobs / blob).is_file())
        with self.assertRaises(MaterialRevoked):
            self.store.confirm(self.release, revoked=True)

    def test_private_copy_is_independent_of_source(self):
        self.store.confirm(self.release, revoked=False)
        input_dir = self.tmp / "input"
        dst = self.store.stage_private_copy(self.release.sha256, input_dir)
        self.assertEqual(dst.read_bytes(), self.release.path.read_bytes())
        # 私有副本为只读
        self.assertEqual(oct(dst.stat().st_mode & 0o777), "0o444")


if __name__ == "__main__":
    unittest.main()
