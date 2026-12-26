"""Static controls for the Vec collector called by the weighted median."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-median-collector"
SHARD = "research/byte-windows/dep-rust-alloc-median-collector-3923.json"
spec = importlib.util.spec_from_file_location("median_collector", PACKET / "check.py")
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class MedianCollector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = collector.step.base.Node()
        cls.windows = collector.step.base.registry_labels()
        cls.body = collector.stored()

    def test_placed_collector(self):
        raw, report = collector.replay(self.node, self.windows, self.body)
        self.assertEqual(report, json.loads((PACKET / "comparison.json").read_bytes()))
        self.assertEqual(raw, (PACKET / "placed.bin").read_bytes())
        self.assertEqual((report["caller"], report["raw_equal_before"], report["unrelocated_equal"],
                          report["raw_equal_after"]), (0x41F9863, 1000, 997, 1033))
        index = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertEqual(index["shards"].count(SHARD), 1)
        row, = json.loads((ROOT / SHARD).read_bytes())["windows"]
        self.assertEqual(row, self.windows[0x3D6C790])
        self.assertEqual((row["component"], row["dependency"]), ("foundation", "rust-alloc"))
        self.assertEqual(row["source"]["body_sha256"], collector.sha(raw))
        self.assertNotIn("relocations", row)

    def test_call_roles_and_relocations(self):
        for i in range(9):
            for attr, value in (("kind", 2), ("addend", 0), ("symbol", "unknown")):
                changed = copy.deepcopy(self.body)
                changed["relocations"][i][attr] = value
                with self.assertRaises(ValueError):
                    collector.replay(self.node, self.windows, changed)
        changed = copy.deepcopy(self.body)
        a, b = changed["relocations"][:2]
        a["symbol"], b["symbol"] = b["symbol"], a["symbol"]
        with self.assertRaisesRegex(ValueError, "destination"):
            collector.replay(self.node, self.windows, changed)

    def test_code_and_exception_table(self):
        for key, offset in (("code", 0), ("code", 255), ("code", 1024), ("lsda", 4)):
            changed = bytearray(self.body[key])
            changed[offset] ^= 1
            with self.assertRaises(ValueError):
                collector.replay(self.node, self.windows, dict(self.body, **{key: bytes(changed)}))
