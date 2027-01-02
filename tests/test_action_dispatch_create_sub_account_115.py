import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-create-sub-account"
SPEC = importlib.util.spec_from_file_location("create_sub_account_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@unittest.skipUnless(v.d.NODE.exists(), "node #115 not installed")
class CreateSubAccount(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frames = v.base.u.Frames(v.d.read_target(v.d.NODE.read_bytes()))
        cls.rows = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["objects"]
        cls.records = v.base.check(cls.frames, cls.rows)

    def rejected(self, change):
        rows = copy.deepcopy(self.rows)
        for row in rows:
            change(row)
        with self.assertRaises(ValueError):
            v.base.check(self.frames, rows)

    def test_whole_function(self):
        self.assertEqual([(r["start"], r["end"]) for r in self.records], [(0x5342e30, 0x53436f6)])
        self.assertEqual(len(self.records[0]["body"]), 2246)

    def test_every_body_byte_matters(self):
        names, stubs = v.base.imports(self.frames.image)
        record = self.records[0]
        start, body = record["start"], record["body"]
        target = self.frames.read(start, len(body))
        row = next(r for r in self.rows if r["symbol"] == record["symbol"])
        for at in range(len(body)):
            changed = bytearray(body)
            changed[at] ^= 1
            try:
                placed = v.base.place(self.frames, names, stubs, start, v.TARGETS[start][2],
                                      dict(row, body=changed.hex()))
            except ValueError:
                continue
            self.assertNotEqual(placed, target, at)

    def test_changed_records(self):
        def flip(key, at=0):
            def change(row):
                raw = bytearray.fromhex(row[key])
                raw[at] ^= 1
                row[key] = raw.hex()
            return change

        self.rejected(flip("cfi"))
        self.rejected(flip("cie"))
        self.rejected(flip("lsda"))
        self.rejected(lambda row: row["relocations"].reverse())

    def test_wrong_callee_is_refused(self):
        plan = list(v.TARGETS[0x5342e30][2])
        plan[13], plan[10] = plan[10], ("4hash", v.PLT, 0x4eff000)
        targets = dict(v.TARGETS)
        targets[0x5342e30] = (*targets[0x5342e30][:2], plan)
        saved = v.base.TARGETS
        v.base.TARGETS = targets
        try:
            with self.assertRaises(ValueError):
                v.base.check(self.frames, self.rows)
        finally:
            v.base.TARGETS = saved

    def test_registered_window(self):
        # Another packet may hold the window for the same function.
        paths = [ROOT / "research/byte-windows.json", *(ROOT / "research/byte-windows").glob("*.json")]
        shard = [w for p in paths for w in json.loads(p.read_text(encoding='utf-8'))["windows"]]
        self.assertLessEqual({(r["start"], r["end"]) for r in self.records}, {(w["start"], w["end"]) for w in shard})


if __name__ == "__main__":
    unittest.main()
