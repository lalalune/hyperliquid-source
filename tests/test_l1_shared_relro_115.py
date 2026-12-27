"""Check the L1 consumers and distinguish identical tables with different addends."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-relro-115"


class L1Relro(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = runpy.run_path(str(PACKET / "verify.py"))
        cls.image = cls.v["uc"].load_target()
        cls.rel = cls.v["relative"](cls.image)
        cls.probe = (PACKET / "probe.bin").read_bytes()

    def test_inventory(self):
        out = self.v["outputs"](self.image, (PACKET / "probe.o").read_bytes())
        for name, data in out.items():
            self.assertEqual((PACKET / name).read_bytes(), data)
        records = json.loads(out["records.json"])
        rows = records["tables"] + records["keys"]
        self.assertEqual([len(r["sites"]) for r in rows], [1, 5, 1, 7, 5, 7, 1, 7])
        self.assertEqual(len({s["caller"] for r in rows for s in r["sites"]}), 15)
        shard = ROOT / "research/data-windows/l1-shared-relro-115.json"
        tables = records["tables"]
        windows = json.loads(shard.read_bytes())["data_windows"]
        for i, (row, window) in enumerate(zip(tables, windows, strict=True)):
            self.assertEqual(window["address"], int(row["address"], 16))
            self.assertEqual(window["source"]["offset"], row["source_offset"])
            self.assertEqual(window["relocations"]["pointer"], ["tables", i, "relocations"])
            self.assertEqual(window["target_body_sha256"], row["target_body_sha256"])

    def test_layout_and_method_corruption(self):
        compare = self.v["compare_table"]
        for va, (offset, _, _) in self.v["TABLES"].items():
            for i in range(offset, offset+32):
                data = bytearray(self.probe)
                data[i] ^= 1
                with self.assertRaisesRegex(ValueError, "table bytes"):
                    compare(self.image, va, self.rel, data)
        for p in (0, 24):
            bad = dict(self.rel)
            bad[0x646EB38+p] = bad[0x649DBB8+p]
            with self.assertRaisesRegex(ValueError, "table slots"):
                compare(self.image, 0x646EB38, bad, self.probe)
        with self.assertRaisesRegex(ValueError, "table slots"):
            compare(self.image, 0x643B520, self.rel | {0x643B520: 0x38F7430}, self.probe)

    def test_other_accessor_with_same_slow_path(self):
        bad = self.rel | {0x641CE88: 0x1D92440}
        with self.assertRaisesRegex(ValueError, "accessor pointer"):
            self.v["compare_words"](self.image, bad, {})
