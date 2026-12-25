import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115  # noqa: E402
import qty_map_entry_115  # noqa: E402


class DoubleShiftTests(unittest.TestCase):
    def run_op(self, module, op, dest, src, count, width=4):
        machine = module.Machine.__new__(module.Machine)
        machine.regs = [0] * 16
        machine.regs[0] = dest
        machine.regs[3] = src
        machine.regs[module.RCX] = count
        machine.cf = machine.of = machine.zf = machine.sf = None
        target = None if (module is qty_map_entry_115 and op == "shrd") else count
        if module is funding_premium115 and op == "shrd":
            target = None
        row = types.SimpleNamespace(op=op, width=width, a=("r", 0), b=("r", 3), target=target, next=0)
        machine.step(row)
        return machine

    def test_count_masked_to_31_not_operand_width(self):
        # 32-bit shld/shrd by 20, not 20 & 15 = 4.
        for module in (qty_map_entry_115, funding_premium115):
            machine = self.run_op(module, "shld", 0x00000001, 0x00000000, 20)
            self.assertEqual(machine.regs[0], 0x00100000)
            self.assertFalse(machine.cf)
            self.assertFalse(machine.zf)
            machine = self.run_op(module, "shrd", 0x00100000, 0x00000000, 20)
            self.assertEqual(machine.regs[0], 0x00000001)
            self.assertFalse(machine.cf)

    def test_flags_for_count_one_and_zero_result(self):
        for module in (qty_map_entry_115, funding_premium115):
            machine = self.run_op(module, "shld", 0x80000000, 0x00000000, 1)
            self.assertEqual(machine.regs[0], 0)
            self.assertTrue(machine.cf)
            self.assertTrue(machine.zf)
            self.assertFalse(machine.sf)
            self.assertTrue(machine.of)
            machine = self.run_op(module, "shrd", 0x00000001, 0x00000000, 1)
            self.assertEqual(machine.regs[0], 0)
            self.assertTrue(machine.cf)
            self.assertTrue(machine.zf)

    def test_count_zero_leaves_flags(self):
        for module in (qty_map_entry_115, funding_premium115):
            machine = module.Machine.__new__(module.Machine)
            machine.regs = [0] * 16
            machine.regs[0] = 0x80000000
            machine.regs[3] = 0xFFFFFFFF
            machine.regs[module.RCX] = 0
            machine.cf = machine.of = machine.zf = machine.sf = True
            row = types.SimpleNamespace(op="shld", width=4, a=("r", 0), b=("r", 3), target=0, next=0)
            machine.step(row)
            self.assertTrue(machine.cf)
            self.assertTrue(machine.zf)
            self.assertEqual(machine.regs[0], 0x80000000)


if __name__ == "__main__":
    unittest.main()
