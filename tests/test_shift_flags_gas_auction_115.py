import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import gas_auction_price as tool  # noqa: E402


def run(op, value, count, width=8):
    machine = tool.Machine(None)
    machine.regs[tool.RBX] = value
    machine.regs[tool.RCX] = count
    machine.step(tool.Insn(0, 3, op, ("r", tool.RBX), ("r", tool.RCX),
                           width=width))
    return machine


class ShiftFlagTests(unittest.TestCase):
    def test_shl_carry_is_last_bit_out(self):
        machine = run("shl", 1 << 63, 1)
        self.assertEqual(machine.regs[tool.RBX], 0)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)
        self.assertTrue(machine.zf)
        machine = run("shl", 0b1010, 2, width=1)
        self.assertEqual(machine.regs[tool.RBX] & 0xFF, 0b101000)
        self.assertFalse(machine.cf)

    def test_shr_carry_and_overflow(self):
        machine = run("shr", 1, 1)
        self.assertEqual(machine.regs[tool.RBX], 0)
        self.assertTrue(machine.cf)
        self.assertFalse(machine.of)
        machine = run("shr", 1 << 63, 1)
        self.assertTrue(machine.of)
        self.assertFalse(machine.cf)

    def test_sar_carry_is_last_bit_out(self):
        machine = run("sar", (1 << 64) - 3, 1)
        self.assertEqual(machine.regs[tool.RBX], (1 << 64) - 2)
        self.assertTrue(machine.cf)
        self.assertFalse(machine.of)

    def test_zero_count_leaves_flags(self):
        machine = tool.Machine(None)
        machine.regs[tool.RBX] = 5
        machine.regs[tool.RCX] = 0
        machine.cf = machine.of = True
        machine.step(tool.Insn(0, 3, "shl", ("r", tool.RBX),
                               ("r", tool.RCX), width=8))
        self.assertEqual(machine.regs[tool.RBX], 5)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)


if __name__ == "__main__":
    unittest.main()
