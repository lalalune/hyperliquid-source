import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import risk_position_family115  # noqa: E402


class RotateFlagTests(unittest.TestCase):
    def run_op(self, op, value, count, width=4):
        machine = risk_position_family115.Machine.__new__(risk_position_family115.Machine)
        machine.regs = [0] * 16
        machine.regs[0] = value
        machine.cf = machine.of = None
        row = types.SimpleNamespace(op=op, width=width, a=("r", 0), b=("i", count), next=0)
        machine.step(row)
        return machine

    def test_rol_ror_set_cf_and_of(self):
        machine = self.run_op("ror", 0x00000001, 1)
        self.assertEqual(machine.regs[0], 0x80000000)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)
        machine = self.run_op("rol", 0x80000000, 1)
        self.assertEqual(machine.regs[0], 0x00000001)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)

    def test_count_masked_to_31_not_operand_width(self):
        # ror by 20 (not 20 & 15 = 4); rol by 20 likewise.
        machine = self.run_op("ror", 0x00100000, 20)
        self.assertEqual(machine.regs[0], 0x00000001)
        self.assertFalse(machine.cf)
        machine = self.run_op("rol", 0x00000001, 20)
        self.assertEqual(machine.regs[0], 0x00100000)
        self.assertFalse(machine.cf)

    def test_count_zero_leaves_flags(self):
        for op in ("rol", "ror"):
            machine = risk_position_family115.Machine.__new__(risk_position_family115.Machine)
            machine.regs = [0] * 16
            machine.regs[0] = 0x80000000
            machine.cf = machine.of = True
            row = types.SimpleNamespace(op=op, width=4, a=("r", 0), b=("i", 0), next=0)
            machine.step(row)
            self.assertTrue(machine.cf)
            self.assertTrue(machine.of)
            self.assertEqual(machine.regs[0], 0x80000000)


if __name__ == "__main__":
    unittest.main()
