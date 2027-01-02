import copy
import importlib.util
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-error-drop-copies"
SPEC = importlib.util.spec_from_file_location("error_drop_copies_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@unittest.skipUnless(v.d.NODE.exists(), "node #115 not installed")
class ErrorDropCopies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frames = v.base.u.Frames(v.d.read_target(v.d.NODE.read_bytes()))
        cls.rows = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["objects"]
        cls.records = v.check(cls.frames, cls.rows)

    def rejected(self, name, change):
        rows = copy.deepcopy(self.rows)
        hit = [r for r in rows if re.search(name, r["symbol"])]
        self.assertTrue(hit)
        for row in hit:
            change(row)
        with self.assertRaises(ValueError):
            v.check(self.frames, rows)

    def test_all_functions(self):
        self.assertEqual(len(self.records), 12)
        self.assertEqual(sum(len(r["body"]) for r in self.records), 10104)

    def test_every_body_byte_matters(self):
        names, stubs = v.base.imports(self.frames.image)
        for record in self.records:
            start, body = record["start"], record["body"]
            target = self.frames.read(start, len(body))
            row = next(r for r in self.rows if (r["symbol"], r["copy"]) == (record["symbol"], record["copy"]))
            for at in range(len(body)):
                changed = bytearray(body)
                changed[at] ^= 1
                try:
                    placed = v.base.place(self.frames, names, stubs, start, v.TARGETS[start][2],
                                     dict(row, body=changed.hex()))
                except ValueError:
                    continue
                self.assertNotEqual(placed, target, (hex(start), at))

    def test_changed_records(self):
        def flip(key, at=0):
            def change(row):
                raw = bytearray.fromhex(row[key])
                raw[at] ^= 1
                row[key] = raw.hex()
            return change

        def cases(row):
            for held in row["data"].values():
                held["table"] = held["table"][1:] + held["table"][:1]

        for key in ("cie", "cfi", "lsda"):
            self.rejected("error_drop", flip(key, -1 if key == "lsda" else 0))
        for change in (cases, lambda row: row["relocations"].reverse()):
            self.rejected("error_drop", change)

    def test_callees_are_not_interchangeable(self):
        """Each build stands for one copy, with that copy's nested drops."""
        pairs = [(io_error, nested) for _, io_error, nested in v.COPIES_IN_NODE.values()]
        self.assertEqual(len({x for pair in pairs for x in pair}), 24)
        names, stubs = v.base.imports(self.frames.image)
        first, second = sorted(v.TARGETS)[:2]
        row = next(r for r in self.rows if r["copy"] == v.COPIES[first])
        placed = v.base.place(self.frames, names, stubs, first, v.TARGETS[first][2], row)
        self.assertNotEqual(placed, self.frames.read(second, len(placed)))

    def test_registered_windows(self):
        # Another packet may hold the window for the same function.
        paths = [ROOT / "research/byte-windows.json", *(ROOT / "research/byte-windows").glob("*.json")]
        shard = [w for p in paths for w in json.loads(p.read_text(encoding='utf-8'))["windows"]]
        self.assertLessEqual({(r["start"], r["end"]) for r in self.records}, {(w["start"], w["end"]) for w in shard})


if __name__ == "__main__":
    unittest.main()
