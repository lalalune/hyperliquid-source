import copy
import importlib.util
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-fee-trial-sub-account"
SPEC = importlib.util.spec_from_file_location("fee_trial_sub_account_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@unittest.skipUnless(v.d.NODE.exists(), "node #115 not installed")
class FeeTrialSubAccount(unittest.TestCase):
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
        self.assertEqual(len(self.records), 4)
        self.assertEqual(sum(len(r["body"]) for r in self.records), 1394)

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

        self.rejected("start_fee_trial", flip("cfi"))
        self.rejected("sub_account_modify", flip("cie"))
        self.rejected("start_fee_trial", flip("body"))
        self.rejected("sub_account_modify", lambda row: row["relocations"].reverse())

    def test_registered_windows(self):
        # Another packet may hold the window for the same function.
        paths = [ROOT / "research/byte-windows.json", *(ROOT / "research/byte-windows").glob("*.json")]
        shard = [w for p in paths for w in json.loads(p.read_text(encoding='utf-8'))["windows"]]
        self.assertLessEqual({(r["start"], r["end"]) for r in self.records}, {(w["start"], w["end"]) for w in shard})


if __name__ == "__main__":
    unittest.main()
