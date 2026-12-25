import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import qty_map_entry_115  # noqa: E402
import transport_lz4_stream_api_115  # noqa: E402


class ShiftFlagTests(unittest.TestCase):
    def run_shift(self, module, op, value, count, width=4, preset=None):
        machine = module.Machine.__new__(module.Machine)
        machine.regs = [0] * 16
        machine.regs[0] = value
        if module is transport_lz4_stream_api_115:
            machine.flags = {"zf": 0, "sf": 0, "cf": preset, "of": preset, "pf": 0}
            row = types.SimpleNamespace(op=op, bits=8 * width, dst=("r", 0),
                                        imm=count, va=0, size=1)
            machine.step(row)
            return machine, machine.flags["cf"], machine.flags["of"]
        machine.cf = machine.of = preset
        row = types.SimpleNamespace(op=op, width=width, a=("r", 0), b=("i", count), next=0)
        machine.step(row)
        return machine, machine.cf, machine.of

    def test_shift_sets_cf_to_last_bit_out_and_of_for_count_one(self):
        for module in (transport_lz4_stream_api_115, qty_map_entry_115):
            cases = [
                ("shl", 0x80000000, 1, 4, True, True),
                ("shl", 0x40000000, 1, 4, False, True),
                ("shr", 0x00000001, 1, 4, True, False),
                ("shr", 0x80000001, 1, 4, True, True),
                ("sar", 0x80000001, 1, 4, True, False),
                ("sar", 0xFFFFFFFF, 31, 4, True, False),
                ("shl", 0xFF, 31, 1, False, False),
                ("shr", 0xFF, 9, 1, False, False),
                ("sar", 0x80, 9, 1, True, False),
            ]
            for op, value, count, width, cf, of in cases:
                with self.subTest(module=module.__name__, op=op, value=value, count=count):
                    _, got_cf, got_of = self.run_shift(module, op, value, count, width)
                    self.assertEqual(bool(got_cf), cf)
                    if count == 1:
                        self.assertEqual(bool(got_of), of)

    def test_count_zero_leaves_flags(self):
        for module in (transport_lz4_stream_api_115, qty_map_entry_115):
            machine, cf, of = self.run_shift(module, "shl", 0x80000000, 0, preset=True)
            self.assertTrue(cf)
            self.assertTrue(of)
            self.assertEqual(machine.regs[0], 0x80000000)


if __name__ == "__main__":
    unittest.main()
