"""Controls for the 13 provisionally identified #3911 functions."""
import importlib.util
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-006-i3911-provisional-nodeip-placement"
spec = importlib.util.spec_from_file_location("provisional_nodeip", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class ProvisionalLayout(unittest.TestCase):
    def test_table_uniqueness(self):
        def make(base):
            return struct.pack("<ii", 100-base, 140-base)
        self.assertEqual(v.table(make(0), 0, 100, [0, 40]), 0)
        for raw in (make(0)+make(8), make(0)[:-1]):
            with self.assertRaisesRegex(ValueError, "nonunique"):
                v.table(raw, 0, 100, [0, 40])

    def test_omit_nearest_peer(self):
        fields = [(4, 4, -4, '["symbol", "test"]')]
        meta = {a: ("f", fields) for a in (100, 110, 130)}
        self.assertEqual(v.select(meta, {100, 110})(100, 0), (130, 4))

    def test_registry(self):
        inputs = v.read(HERE / "inputs.json")
        self.assertEqual(len({r["start"] for r in inputs}), len(inputs),
                         "duplicate input start")
        self.assertEqual(len({r["id"] for r in inputs}), len(inputs),
                         "duplicate input id")
        data = (HERE / "placed.bin").read_bytes()
        for name in {r["shard"] for r in inputs}:
            rows = v.read(v.SHARDS / name)["windows"]
            for rec in (r for r in inputs if r["shard"] == name):
                row, = [w for w in rows if w["id"] == rec["id"]]
                before = row["prior_candidate"]
                self.assertEqual(before["source"], rec["source"])
                self.assertEqual(before["relocations"], rec["relocations"])
                self.assertEqual(before["component"], row["component"])
                self.assertEqual(before["dependency"], row["dependency"])
                pos = row["source"]["offset"]
                self.assertTrue(0 <= pos
                                and pos+row["source"]["length"] <= len(data),
                                "source slice outside placed.bin")
                self.assertEqual(row["target_body_sha256"], v.digest(data[pos:pos+row["source"]["length"]]))
                self.assertFalse(row.get("relocations"))


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class ProvisionalPredictions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()

    def test_replay(self):
        data, report = v.calculate(self.image)
        self.assertEqual(data, (HERE / "placed.bin").read_bytes())
        self.assertEqual(report, v.read(HERE / "records.json"))

    def test_all_provisional_bodies_withheld(self):
        rows, _ = v.scope()
        offsets = [(int(row["address"], 16), int(row["bytes"])) for row in rows]
        data = bytearray(self.image.data)
        for start, length in offsets:
            p = self.image._offset(".text", start)
            data[p:p+length] = bytes(length)
        original = self.image.body

        def guarded(start, length):
            for base, size in offsets:
                self.assertTrue(start+length <= base or start >= base+size)
            return original(start, length)

        with patch.object(self.image, "data", data), patch.object(self.image, "body", guarded):
            linked, _ = v.predict(self.image, v.read(HERE / "inputs.json"))
        self.assertEqual(linked, (HERE / "placed.bin").read_bytes())


if __name__ == "__main__":
    unittest.main()
