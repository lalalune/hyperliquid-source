import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-btreeset-key-collect"
SPEC = importlib.util.spec_from_file_location("btreeset_key_collect_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@unittest.skipUnless(v.d.NODE.exists(), "node #115 not installed")
class BTreeSetKeyCollect(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frames = v.u.Frames(v.d.read_target(v.d.NODE.read_bytes()))
        cls.rows = json.loads((PACKET / "records.json").read_text())["objects"]
        cls.records = v.check(cls.frames, cls.rows)

    def test_all_functions(self):
        self.assertEqual(len(self.records), 3)
        self.assertEqual(sum(len(r["body"]) for r in self.records), 1086)
        self.assertEqual(set(r["dependency"] for r in self.records), set(["rust-core"]))

    def test_each_copy_has_its_own_instance(self):
        seen = {}
        for r in self.records:
            self.assertNotIn((r["copy"], r["symbol"]), seen)
            seen[(r["copy"], r["symbol"])] = r["start"]

    def test_every_body_byte_matters(self):
        names, stubs = v.imports(self.frames.image)
        for record in self.records:
            start, body = record["start"], record["body"]
            target = self.frames.read(start, len(body))
            row = next(r for r in self.rows if r["symbol"] == record["symbol"] and r["copy"] == record["copy"])
            for at in range(len(body)):
                changed = bytearray(body)
                changed[at] ^= 1
                try:
                    placed = v.place(self.frames, names, stubs, start, v.TARGETS[start][2],
                                     dict(row, body=changed.hex()))
                except ValueError:
                    continue
                self.assertNotEqual(placed, target, (hex(start), at))

    def test_changed_records(self):
        for key in ("lsda", "cfi"):
            rows = copy.deepcopy(self.rows)
            for row in rows:
                raw = bytearray.fromhex(row[key])
                raw[-1] ^= 1
                row[key] = raw.hex()
            with self.assertRaises(ValueError):
                v.check(self.frames, rows)

    def test_wrong_operands(self):
        names, stubs = v.imports(self.frames.image)
        start, size = 0x50f9920, 362
        row = next(r for r in self.rows if r["copy"] == "timed" and v.place(self.frames, names, stubs, start,
                   v.TARGETS[start][2], r) == self.frames.read(start, size))
        other = v.TARGETS[0x50fb0e0][2]
        self.assertNotEqual(v.place(self.frames, names, stubs, start, other, row), self.frames.read(start, size))
        direct = v.TARGETS[0x2784e50][2]
        self.assertNotEqual(v.place(self.frames, names, stubs, start, direct, row), self.frames.read(start, size))

    def test_registered_windows(self):
        paths = [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]
        shard = [w for p in paths for w in json.loads(p.read_text())["windows"]]
        self.assertLessEqual({(r["start"], r["end"]) for r in self.records}, {(w["start"], w["end"]) for w in shard})


if __name__ == "__main__":
    unittest.main()
