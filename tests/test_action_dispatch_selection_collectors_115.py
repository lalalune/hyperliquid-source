import copy
import importlib.util
import json
from pathlib import Path
import re
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-selection-collectors"
SPEC = importlib.util.spec_from_file_location("selection_collectors_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@unittest.skipUnless(v.d.NODE.exists(), "node #115 not installed")
class SelectionCollectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frames = v.u.Frames(v.d.read_target(v.d.NODE.read_bytes()))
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
        self.assertEqual(len(self.records), 16)
        self.assertEqual(sum(len(r["body"]) for r in self.records), 5463)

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

        self.rejected("11try_process", flip("lsda", -1))
        self.rejected("11try_process", flip("cfi"))
        self.rejected("12sub_transfer", flip("cie"))
        self.rejected("10liquidator17h", lambda row: row["relocations"].reverse())

    def test_changed_jump_table(self):
        def change(row):
            for cases in row["tables"].values():
                cases[0], cases[-1] = cases[-1], cases[0]
        self.rejected(r"BTreeMap\$.*6insert", change)

    def test_wrong_callee(self):
        start = 0x2784740
        names, stubs = v.imports(self.frames.image)
        row = next(r for r in self.rows if "11try_process" in r["symbol"])
        target = self.frames.read(start, 362)
        self.assertEqual(v.place(self.frames, names, stubs, start, v.TARGETS[start][2], row), target)
        other = v.TARGETS[0x27848b0][2]
        self.assertNotEqual(v.place(self.frames, names, stubs, start, other, row), target)

    def test_shared_body_is_rejected(self):
        # With one build for all copies, a callee would stand for two addresses.
        rows = [dict(r, copy="timed") for r in self.rows if r["copy"] == "direct"]
        with self.assertRaisesRegex(ValueError, "two addresses"):
            records = {s: t for s, t in v.TARGETS.items() if t[0] == "collect"}
            with mock.patch.object(v, "TARGETS", records), mock.patch.object(v, "copy_of", lambda start: "timed"):
                v.check(self.frames, rows)

    def test_registered_windows(self):
        # Another packet may hold the window for the same function.
        paths = [ROOT / "research/byte-windows.json", *(ROOT / "research/byte-windows").glob("*.json")]
        shard = [w for p in paths for w in json.loads(p.read_text(encoding='utf-8'))["windows"]]
        self.assertLessEqual({(r["start"], r["end"]) for r in self.records}, {(w["start"], w["end"]) for w in shard})


if __name__ == "__main__":
    unittest.main()
