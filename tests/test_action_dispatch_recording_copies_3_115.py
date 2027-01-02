import copy
import importlib.util
import json
from pathlib import Path
import re
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-recording-copies-3"
SPEC = importlib.util.spec_from_file_location("recording_copies_3_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@unittest.skipUnless(v.d.NODE.exists(), "node #115 not installed")
class RecordingCopies3(unittest.TestCase):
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
        self.assertEqual(len(self.records), 16)
        self.assertEqual(sum(len(r["body"]) for r in self.records), 4444)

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

        self.rejected("9inner_set", flip("cfi"))
        self.rejected("8inner_56", flip("cie"))
        self.rejected("6l1vote", flip("body"))
        self.rejected("8inner_54", lambda row: row["relocations"].reverse())
        self.rejected("8inner_77", lambda row: row["relocations"].pop())

    def test_shared_body_is_rejected(self):
        # One build cannot serve both routers, because its callee would need two addresses.
        both = {s: (name, "9inner_set", plan) for s, (name, _, plan) in v.TARGETS.items()
                if name == "agent_set_abstraction"}
        rows = [r for r in self.rows if r["copy"] == "timed"]
        with mock.patch.object(v.base, "TARGETS", both), mock.patch.object(v.base, "COPIES", dict.fromkeys(both, "timed")):
            with self.assertRaisesRegex(ValueError, "two addresses"):
                v.check(self.frames, rows)

    def test_registered_windows(self):
        # Another packet may hold the window for the same function.
        paths = [ROOT / "research/byte-windows.json", *(ROOT / "research/byte-windows").glob("*.json")]
        shard = [w for p in paths for w in json.loads(p.read_text(encoding='utf-8'))["windows"]]
        self.assertLessEqual({(r["start"], r["end"]) for r in self.records}, {(w["start"], w["end"]) for w in shard})


if __name__ == "__main__":
    unittest.main()
