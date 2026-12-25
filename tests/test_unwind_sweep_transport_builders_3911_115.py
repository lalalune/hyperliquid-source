"""RE-002 #11364 / #3911: transport unwind sweep (packet builders) rows recheck against #115 and the controls reject."""
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11364-unwind-sweep-transport-builders"
SPEC = importlib.util.spec_from_file_location("unwind_sweep_transport_builders_3911", PACKET / "verify.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class UnwindSweepTransportBuilders3911(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = mod.unwind.load_target()

    def test_rows_recheck(self):
        rows, _, totals = mod.sweep.check(self.target)
        self.assertEqual(rows, 17)
        self.assertEqual(totals["open.equal"]["windows"], 13)
        self.assertEqual(sum(v["windows"] for v in totals.values()), rows)

    def test_negative_controls_rejected(self):
        results = mod.sweep.controls(self.target)
        self.assertGreaterEqual(len(results), 6)
        for name, outcome in results:
            self.assertEqual(outcome, "rejected", name)

    def test_reader_selects_by_elf_type(self):
        # ET_REL goes to the relocatable reader, everything else to the linked one; both refuse a bare header.
        for kind in (1, 3):
            blob = b"\x7fELF" + bytes(12) + struct.pack("<HH", kind, 62) + bytes(44)
            with self.assertRaises(Exception):
                mod.reader(blob)


if __name__ == "__main__":
    unittest.main()
