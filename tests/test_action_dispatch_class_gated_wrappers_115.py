import copy
import importlib.util
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-class-gated-wrappers"
SPEC = importlib.util.spec_from_file_location("class_gated_wrappers_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@unittest.skipUnless(v.d.NODE.exists(), "node #115 not installed")
class ClassGatedWrappers(unittest.TestCase):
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
        self.assertEqual(len(self.records), 14)
        self.assertEqual(sum(len(r["body"]) for r in self.records), 5832)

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

        self.rejected("6deploy", flip("cfi"))
        self.rejected("14class_transfer", flip("cie"))
        self.rejected("10send_asset", flip("body"))
        self.rejected("17sub_spot_transfer", lambda row: row["relocations"].reverse())
        self.rejected("6deploy", lambda row: [x.__setitem__(2, 16) for x in row["locations"][:1]])
        self.rejected("6deploy", lambda row: [x.__setitem__(1, 220) for x in row["locations"][1:]])

    def test_layouts_differ(self):
        # Every function reads the account map, so a copy fits only its own layout.
        names, stubs = v.imports(self.frames.image)
        for start, (_, pattern, plan) in v.TARGETS.items():
            if plan[0][0] == "7account":
                continue  # the direct copies read no field that moves
            rows = [r for r in self.rows if re.search(pattern + "17h", r["symbol"]) and r["copy"] != "direct"]
            target = self.frames.read(start, len(rows[0]["body"]) // 2)
            equal = [v.place(self.frames, names, stubs, start, plan, r) == target for r in rows]
            self.assertEqual(sorted(equal), [False, True], hex(start))

    def test_registered_windows(self):
        # Another packet may hold the window for the same function.
        paths = [ROOT / "research/byte-windows.json", *(ROOT / "research/byte-windows").glob("*.json")]
        shard = [w for p in paths for w in json.loads(p.read_text(encoding='utf-8'))["windows"]]
        self.assertLessEqual({(r["start"], r["end"]) for r in self.records}, {(w["start"], w["end"]) for w in shard})


if __name__ == "__main__":
    unittest.main()
