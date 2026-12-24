import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_listed_set115  # noqa: E402
import order_price_shape_115  # noqa: E402

TOOLS = (staking_listed_set115, order_price_shape_115)


def run(tool, width, rax, rbx):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.step(tool.Insn(0, 4, "btr", ("r", tool.RAX), ("r", tool.RBX),
                           width=width))
    return machine


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class BtrTests(unittest.TestCase):
    def test_decode_btr(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x48, 0x0F, 0xA3, 0xD8]), 0)
                self.assertEqual((row.op, row.width), ("btr", 8))

    def test_btr_clears_the_selected_bit(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, 8, 0xFF, 3)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)
                self.assertTrue(machine.cf)

    def test_btr_of_a_clear_bit_reports_cf_clear(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, 8, 0xF7, 3)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)
                self.assertFalse(machine.cf)

    def test_register_bit_index_is_taken_modulo_operand_size(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, 8, 0xFF, 64 + 3)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)
                self.assertTrue(machine.cf)

    def test_dword_btr_zero_extends_and_word_btr_preserves_upper(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, 4, 0xDEADBEEF000000FF, 3)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)
                machine = run(tool, 2, 0xDEADBEEF1234FFFF, 3)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF1234FFF7)


if __name__ == "__main__":
    unittest.main()
