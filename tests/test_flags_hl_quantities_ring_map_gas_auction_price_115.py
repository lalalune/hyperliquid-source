import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import gas_auction_price  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402


class FlagTests(unittest.TestCase):
    def run_shift(self, op, value, count, width=4, flags=None):
        machine = hl_quantities_ring_map_115.Machine.__new__(
            hl_quantities_ring_map_115.Machine)
        machine.regs = [0] * 16
        machine.regs[0] = value
        machine.cf = machine.of = flags
        row = types.SimpleNamespace(op=op, width=width, a=("r", 0),
                                    b=("i", count), next=0)
        machine.step(row)
        return machine

    def test_shift_sets_cf_to_last_bit_out_and_of_for_count_one(self):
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
            with self.subTest(op=op, value=value, count=count):
                machine = self.run_shift(op, value, count, width)
                self.assertEqual(machine.cf, cf)
                if count == 1:
                    self.assertEqual(machine.of, of)

    def test_shift_count_zero_and_pf_parity(self):
        machine = self.run_shift("shl", 0x80000000, 0, flags=True)
        self.assertEqual((machine.regs[0], machine.cf, machine.of),
                         (0x80000000, True, True))
        gas = gas_auction_price.Machine.__new__(gas_auction_price.Machine)
        for result, pf in [(0x03, True), (0x01, False), (0x101, False),
                           (0x100, True), (0xFF, True)]:
            gas.pf = None
            gas.set_logic(result, 8)
            self.assertEqual((gas.pf, gas.condition(10), gas.condition(11)),
                             (pf, pf, not pf))
        gas.pf = None
        gas.add_sub(1, 2, 0, 8, False)  # 3: even parity
        self.assertTrue(gas.pf)
        gas.pf = None
        gas.add_sub(3, 1, 0, 8, True)  # 2: odd parity
        self.assertFalse(gas.pf)


if __name__ == "__main__":
    unittest.main()
