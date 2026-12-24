import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_eth_event_wire_115  # noqa: E402
import mid_market_order_builder_115  # noqa: E402

TOOLS = (bridge_eth_event_wire_115, mid_market_order_builder_115)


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

    def test_qword_mul_div_unchanged(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "mul", 8, 0x100000000, 0x10, 0)
                self.assertEqual(machine.regs[tool.RAX], 0x1000000000)
                self.assertEqual(machine.regs[tool.RDX], 0)
                machine = run(tool, "div", 8, 0x105, 16, 0)
                self.assertEqual(machine.regs[tool.RAX], 16)
                self.assertEqual(machine.regs[tool.RDX], 5)

    def test_one_operand_imul_follows_the_operand_width(self):
        # Checked against the CPU: byte imul writes AX only, word and dword use DX:AX and EDX:EAX.
        cases = [(1, 0x12FE, 3, 0x99, 0xFFFA, 0x99, False),
                 (1, 0x0064, 3, 0x99, 0x012C, 0x99, True),
                 (2, 0xDEADBEEF0000FFFE, 3, 0x1111111100000000,
                  0xDEADBEEF0000FFFA, 0x111111110000FFFF, False),
                 (4, 0xDEADBEEF80000000, 2, 0x1111111100000000, 0, 0xFFFFFFFF, True),
                 (8, (1 << 64) - 2, 3, 0, (1 << 64) - 6, (1 << 64) - 1, False)]
        for tool in (bridge_eth_event_wire_115,):
            for width, rax, rbx, rdx, want_rax, want_rdx, overflow in cases:
                with self.subTest(tool=tool.__name__, width=width, rax=hex(rax)):
                    machine = run(tool, "imul1", width, rax, rbx, rdx)
                    self.assertEqual(machine.regs[tool.RAX], want_rax)
                    self.assertEqual(machine.regs[tool.RDX], want_rdx)
                    self.assertEqual((machine.cf, machine.of), (overflow, overflow))


if __name__ == "__main__":
    unittest.main()
