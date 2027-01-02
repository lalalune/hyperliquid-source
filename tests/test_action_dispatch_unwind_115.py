import importlib.util
import json
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-dispatch-unwind"
SPEC = importlib.util.spec_from_file_location("dispatch_unwind_115", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


@unittest.skipUnless(v.d.NODE.exists(), "node #115 not installed")
class DispatchUnwind(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frames = v.Frames(v.d.read_target(v.d.NODE.read_bytes()))
        cls.rows = v.scope()
        cls.records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["records"]

    def test_all_records(self):
        self.assertEqual(v.check(self.frames, self.rows, self.records),
                         dict(fdes=105, text=138081, cfi=6807, tables=100, lsda=4300, padded=4))

    def test_every_rebuilt_byte_matters(self):
        for r in self.records:
            native = self.frames.get(int(r["start"], 16))
            parts = [bytes.fromhex(r["cie"]), bytes.fromhex(r["cfi"]),
                     None if r["lsda"] is None else bytes.fromhex(r["lsda"])]
            for i, part in enumerate(parts):
                for at in range(len(part or b"")):
                    changed = bytearray(part)
                    changed[at] ^= 1
                    with self.assertRaises(ValueError, msg=(r["start"], i, at)):
                        v.compare(native, self.frames.read, *parts[:i], bytes(changed), *parts[i+1:])

    def test_missing_table_or_record(self):
        row = next(r for r in self.records if r["lsda"])
        native = self.frames.get(int(row["start"], 16))
        with self.assertRaisesRegex(ValueError, "LSDA presence"):
            v.compare(native, self.frames.read, bytes.fromhex(row["cie"]), bytes.fromhex(row["cfi"]), None)
        with self.assertRaisesRegex(ValueError, "record set"):
            v.check(self.frames, self.rows, self.records[1:])

    def test_old_elapsed_table_is_rejected(self):
        # The earlier stub could not unwind, so the clean-up range stopped after the clock call.
        for start, short in ((0x2bda7c0, 0x0a), (0x2bdbaa0, 0x0a), (0x55f99b0, 0x0a)):
            row = next(r for r in self.records if int(r["start"], 16) == start)
            table = bytearray.fromhex(row["lsda"])
            self.assertNotEqual(table[12], short)
            table[12] = short
            with self.assertRaisesRegex(ValueError, "LSDA"):
                v.compare(self.frames.get(start), self.frames.read, bytes.fromhex(row["cie"]),
                          bytes.fromhex(row["cfi"]), bytes(table))


if __name__ == "__main__":
    unittest.main()
