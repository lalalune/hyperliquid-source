import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import const_name_flow_115  # noqa: E402
import bole_index_writer_115  # noqa: E402

TOOLS = (const_name_flow_115, bole_index_writer_115)
IMUL_TOOLS = (const_name_flow_115, bole_index_writer_115)


def run(tool, op, width, rax, rbx, rdx):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.regs[tool.RDX] = rdx
    machine.step(tool.Insn(0, 2, op, ("r", tool.RBX), width=width))
    return machine


class ByteMulDivTests(unittest.TestCase):
    def test_byte_mul_writes_ax_and_leaves_rdx(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "mul", 1, 0x1234, 0x10, 0x99)
                self.assertEqual(machine.regs[tool.RAX], 0x0340)
                self.assertEqual(machine.regs[tool.RDX], 0x99)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)

    def test_byte_mul_small_product_clears_cf_of(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "mul", 1, 0x1203, 0x10, 0)
                self.assertEqual(machine.regs[tool.RAX], 0x0030)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)

    def test_byte_imul_writes_ax_and_leaves_rdx(self):
        for tool in IMUL_TOOLS:
            with self.subTest(tool=tool.__name__):
                # AL=-2, src=3 -> AX=-6, sign-extended product fits in AL
                # range check: -6 is within [-128, 127], so CF=OF=0.
                machine = run(tool, "imul1", 1, 0x12FE, 3, 0x99)
                self.assertEqual(machine.regs[tool.RAX], 0xFFFA)
                self.assertEqual(machine.regs[tool.RDX], 0x99)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)
                # AL=100, src=3 -> AX=300, does not fit in AL: CF=OF=1.
                machine = run(tool, "imul1", 1, 0x0064, 3, 0x99)
                self.assertEqual(machine.regs[tool.RAX], 0x012C)
                self.assertEqual(machine.regs[tool.RDX], 0x99)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)

    def test_byte_div_uses_ax_dividend_and_ah_remainder(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "div", 1, 0x0105, 16, 0x99)
                self.assertEqual(machine.regs[tool.RAX], 0x0510)
                self.assertEqual(machine.regs[tool.RDX], 0x99)

    def test_byte_div_overflow_and_zero_fault(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.Halt):
                    run(tool, "div", 1, 0xFF00, 1, 0)
                with self.assertRaises(tool.Halt):
                    run(tool, "div", 1, 0x0105, 0, 0)

    def test_word_mul_div_preserve_upper_bits(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "mul", 2, 0xDEADBEEF00000100,
                              0x10, 0x1111111100000000)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF00001000)
                self.assertEqual(machine.regs[tool.RDX], 0x1111111100000000)
                machine = run(tool, "div", 2, 0xDEADBEEF00001005,
                              16, 0x1111111100000000)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF00000100)
                self.assertEqual(machine.regs[tool.RDX], 0x1111111100000005)

    def test_word_imul_preserves_upper_bits(self):
        for tool in IMUL_TOOLS:
            with self.subTest(tool=tool.__name__):
                # AX=-2, src=3 -> DX:AX=-6 (0xFFFF:0xFFFA), upper bits kept.
                machine = run(tool, "imul1", 2, 0xDEADBEEF0000FFFE,
                              3, 0x1111111100000000)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF0000FFFA)
                self.assertEqual(machine.regs[tool.RDX], 0x111111110000FFFF)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)

    def test_qword_mul_div_unchanged(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "mul", 8, 0x100000000, 0x10, 0)
                self.assertEqual(machine.regs[tool.RAX], 0x1000000000)
                self.assertEqual(machine.regs[tool.RDX], 0)
                machine = run(tool, "div", 8, 0x1005, 16, 0)
                self.assertEqual(machine.regs[tool.RAX], 0x100)
                self.assertEqual(machine.regs[tool.RDX], 5)


if __name__ == "__main__":
    unittest.main()
