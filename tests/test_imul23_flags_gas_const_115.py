import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import const_name_flow_115  # noqa: E402
import gas_auction_price  # noqa: E402

TOOLS = (gas_auction_price, const_name_flow_115)


def run2(tool, width, left, right, cf=False, of=False):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = left
    machine.regs[tool.RBX] = right
    machine.cf, machine.of = cf, of
    machine.step(tool.Insn(0, 3, "imul2", ("r", tool.RAX),
                           ("r", tool.RBX), width=width))
    return machine


def run3(tool, width, left, imm, cf=False, of=False):
    machine = tool.Machine(None)
    machine.regs[tool.RBX] = left
    machine.cf, machine.of = cf, of
    machine.step(tool.Insn(0, 4, "imul3", ("r", tool.RAX),
                           ("r", tool.RBX), width=width, target=imm))
    return machine


class Imul23FlagTests(unittest.TestCase):
    def test_imul2_dword_overflow_and_exact_fit(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 0x40000000 * 4 = 2**32 does not fit a signed dword.
                machine = run2(tool, 4, 0x40000000, 4)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)
                # -2 * 0x40000000 = -2**31 fits exactly, so stale
                # CF/OF from an earlier instruction must be cleared.
                machine = run2(tool, 4, 0xFFFFFFFE, 0x40000000,
                               cf=True, of=True)
                self.assertEqual(machine.regs[tool.RAX], 0x80000000)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)

    def test_imul2_qword_and_word_widths(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run2(tool, 8, (1 << 64) - 3, 5, cf=True, of=True)
                self.assertEqual(machine.regs[tool.RAX], (1 << 64) - 15)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)
                machine = run2(tool, 8, 1 << 62, 4)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)
                # 0x4000 * 4 = 0x10000 overflows a signed word even
                # though it would fit a dword.
                machine = run2(tool, 2, 0x4000, 4)
                self.assertEqual(machine.regs[tool.RAX] & 0xFFFF, 0)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)

    def test_imul3_immediate_overflow_and_fit(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run3(tool, 4, 0x20000000, 8)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)
                # Negative immediate (6B sign-extended), product fits.
                machine = run3(tool, 4, 7, -6, cf=True, of=True)
                self.assertEqual(machine.regs[tool.RAX], 0xFFFFFFD6)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)
                # Most-negative dword times -1 overflows.
                machine = run3(tool, 4, 0x80000000, -1)
                self.assertEqual(machine.regs[tool.RAX], 0x80000000)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)


if __name__ == "__main__":
    unittest.main()
