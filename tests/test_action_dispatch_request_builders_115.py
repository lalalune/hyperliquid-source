import copy
import importlib.util
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-request-builders"
SPEC = importlib.util.spec_from_file_location("request_builders_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@unittest.skipUnless(v.d.NODE.exists(), "node #115 not installed")
class RequestBuilders(unittest.TestCase):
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
        self.assertEqual(len(self.records), 9)
        self.assertEqual(sum(len(r["body"]) for r in self.records), 4317)

    def test_every_body_byte_matters(self):
        names, stubs = v.imports(self.frames.image)
        for record in self.records:
            start, body = record["start"], record["body"]
            target = self.frames.read(start, len(body))
            row = next(r for r in self.rows if r["symbol"] == record["symbol"])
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
        def flip(key, at=0):
            def change(row):
                raw = bytearray.fromhex(row[key])
                raw[at] ^= 1
                row[key] = raw.hex()
            return change

        self.rejected("14number_request", flip("cfi"))
        self.rejected("12text_request", flip("cie"))
        self.rejected("12name_request", flip("body"))
        self.rejected("12name_request", lambda row: row["relocations"].reverse())
        self.rejected("12text_request", lambda row: row["relocations"].pop())

    def test_layouts_differ(self):
        # Only the number wrapper reads a field that moves in the recording layout.
        names, stubs = v.imports(self.frames.image)
        for start, copies in ((0x2c33690, ["direct", "timed"]), (0x55772d0, ["direct", "timed"]), (0x55770e0, ["recording"])):
            _, pattern, plan = v.TARGETS[start]
            rows = [r for r in self.rows if re.search(pattern + "17h", r["symbol"])]
            target = self.frames.read(start, len(rows[0]["body"]) // 2)
            equal = [r["copy"] for r in rows
                     if v.place(self.frames, names, stubs, start, plan, r) == target]
            self.assertEqual((len(rows), equal), (3, copies), hex(start))

    def test_registered_windows(self):
        # Another packet may hold the window for the same function.
        paths = [ROOT / "research/byte-windows.json", *(ROOT / "research/byte-windows").glob("*.json")]
        shard = [w for p in paths for w in json.loads(p.read_text(encoding='utf-8'))["windows"]]
        self.assertLessEqual({(r["start"], r["end"]) for r in self.records}, {(w["start"], w["end"]) for w in shard})


if __name__ == "__main__":
    unittest.main()
