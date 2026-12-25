import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class Imm16Tests(unittest.TestCase):
    def test_66_69_decodes_imm16_not_imm32(self):
        # imul ax, bx, 0x1234; ret -- the imm16 ends before the ret.
        row = x86_115.decode(window([0x66, 0x69, 0xC3, 0x34, 0x12, 0xC3]), 0)
        self.assertEqual((row.op, row.width, row.size, row.target),
                         ("imul3", 2, 5, 0x1234))
        self.assertEqual(x86_115.decode(
            window([0x66, 0x69, 0xC3, 0x34, 0x12, 0xC3]), row.size).op, "ret")
        # Control: without 66 the immediate is imm32.
        row = x86_115.decode(
            window([0x69, 0xC3, 0x78, 0x56, 0x34, 0x12, 0xC3]), 0)
        self.assertEqual((row.op, row.width, row.size, row.target),
                         ("imul3", 4, 6, 0x12345678))

    def test_66_f7_0_decodes_imm16_not_imm32(self):
        # test bx, 0x1234; ret
        row = x86_115.decode(window([0x66, 0xF7, 0xC3, 0x34, 0x12, 0xC3]), 0)
        self.assertEqual((row.op, row.width, row.size, row.b),
                         ("test", 2, 5, ("i", 0x1234)))
        self.assertEqual(x86_115.decode(
            window([0x66, 0xF7, 0xC3, 0x34, 0x12, 0xC3]), row.size).op, "ret")
        row = x86_115.decode(
            window([0xF7, 0xC3, 0x78, 0x56, 0x34, 0x12, 0xC3]), 0)
        self.assertEqual((row.op, row.width, row.size, row.b),
                         ("test", 4, 6, ("i", 0x12345678)))

    def test_66_a9_decodes_imm16_not_imm32(self):
        # test ax, 0x1234; ret
        row = x86_115.decode(window([0x66, 0xA9, 0x34, 0x12, 0xC3]), 0)
        self.assertEqual((row.op, row.width, row.size, row.b),
                         ("test", 2, 4, ("i", 0x1234)))
        self.assertEqual(x86_115.decode(
            window([0x66, 0xA9, 0x34, 0x12, 0xC3]), row.size).op, "ret")
        row = x86_115.decode(window([0xA9, 0x78, 0x56, 0x34, 0x12, 0xC3]), 0)
        self.assertEqual((row.op, row.width, row.size, row.b),
                         ("test", 4, 5, ("i", 0x12345678)))

    def test_imul3_width2_executes_and_preserves_upper_bits(self):
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RAX] = 0xDEADBEEF12340000
        machine.regs[x86_115.RBX] = 3
        machine.step(x86_115.Insn(0, 5, "imul3", ("r", x86_115.RAX),
                                  ("r", x86_115.RBX), width=2, target=-2))
        self.assertEqual(machine.regs[x86_115.RAX], 0xDEADBEEF1234FFFA)
        self.assertFalse(machine.cf)
        self.assertFalse(machine.of)
        # 0x4000 * 4 does not fit in int16: CF/OF set, low word kept.
        machine.regs[x86_115.RBX] = 0x4000
        machine.step(x86_115.Insn(0, 5, "imul3", ("r", x86_115.RAX),
                                  ("r", x86_115.RBX), width=2, target=4))
        self.assertEqual(machine.regs[x86_115.RAX] & 0xFFFF, 0)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)


if __name__ == "__main__":
    unittest.main()
