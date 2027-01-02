import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-pending-evm-tx-check"
SPEC = importlib.util.spec_from_file_location("pending_evm_tx_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@unittest.skipUnless(v.d.NODE.exists(), "node #115 not installed")
class PendingEvmTx(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frames = v.u.Frames(v.d.read_target(v.d.NODE.read_bytes()))
        cls.rows = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["objects"]
        cls.records = v.check(cls.frames, cls.rows)

    def rejected(self, change):
        rows = copy.deepcopy(self.rows)
        for row in rows:
            change(row)
        with self.assertRaises(ValueError):
            v.check(self.frames, rows)

    def test_whole_function(self):
        self.assertEqual([(r["start"], r["end"]) for r in self.records], [(0x4210fa0, 0x42114d1)])
        blob = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(blob, b"".join(r["body"] + r["placed"] for r in self.records))

    def test_every_body_byte_matters(self):
        names, stubs = v.base.imports(self.frames.image)
        record, target = self.records[0], v.PLAN["targets"][0]
        start, body = record["start"], record["body"]
        text = self.frames.read(start, len(body))
        row = next(r for r in self.rows if r["symbol"] == record["symbol"])
        for at in range(len(body)):
            changed = bytearray(body)
            changed[at] ^= 1
            try:
                placed = v.place(self.frames, names, stubs, target, dict(row, body=changed.hex()))
            except ValueError:
                continue
            self.assertNotEqual(placed, text, hex(start + at))

    def test_changed_records(self):
        def flip(key):
            def change(row):
                raw = bytearray.fromhex(row[key])
                raw[0] ^= 1
                row[key] = raw.hex()
            return change

        self.rejected(flip("cfi"))
        self.rejected(flip("cie"))
        self.rejected(lambda row: row["relocations"].reverse())

    def test_wrong_callee_is_refused(self):
        targets = copy.deepcopy(v.PLAN["targets"])
        operand = targets[0]["operands"][9]
        self.assertEqual(operand, ["4hash", 4, 0x3ef3bd0])
        operand[2] = next(a for a in sorted(self.frames.at) if a > operand[2])
        with self.assertRaises(ValueError):
            v.check(self.frames, self.rows, targets)

    def test_registered_window(self):
        paths = [ROOT / "research/byte-windows.json", *(ROOT / "research/byte-windows").glob("*.json")]
        known = [w for p in paths for w in json.loads(p.read_text(encoding='utf-8'))["windows"]]
        self.assertLessEqual({(r["start"], r["end"]) for r in self.records}, {(w["start"], w["end"]) for w in known})


if __name__ == "__main__":
    unittest.main()
