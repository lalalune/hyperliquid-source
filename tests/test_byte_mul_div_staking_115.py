import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_admission_gate115  # noqa: E402
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

TOOLS = (staking_admission_gate115, staking_listed_set115,
         staking_membership_request115, staking_snapshot_members115,
         staking_validator_nested_key115, staking_validator_reference115,
         staking_validator_snapshot115)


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
                machine = run(tool, "mul", 1, 0xDEAD000000001234, 0x10, 0x99)
                self.assertEqual(machine.regs[tool.RAX], 0xDEAD000000000340)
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
                machine = run(tool, "div", 1, 0xDEAD000000000105, 16, 0x99)
                self.assertEqual(machine.regs[tool.RAX], 0xDEAD000000000510)
                self.assertEqual(machine.regs[tool.RDX], 0x99)

    def test_byte_div_overflow_and_zero_fault(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.Halt):
                    run(tool, "div", 1, 0xFF00, 1, 0)
                with self.assertRaises(tool.Halt):
                    run(tool, "div", 1, 0x0105, 0, 0)

    def test_byte_imul_writes_ax_and_leaves_rdx(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # AL=-2, BL=3 -> AX=-6, CF=OF=0 (AH is the sign extension)
                machine = run(tool, "imul1", 1, 0xDEAD0000000012FE, 3, 0x99)
                self.assertEqual(machine.regs[tool.RAX], 0xDEAD00000000FFFA)
                self.assertEqual(machine.regs[tool.RDX], 0x99)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)
                # AL=0x40, BL=4 -> AX=0x0100, CF=OF=1
                machine = run(tool, "imul1", 1, 0x40, 4, 0x99)
                self.assertEqual(machine.regs[tool.RAX], 0x0100)
                self.assertEqual(machine.regs[tool.RDX], 0x99)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)

    def test_word_mul_div_imul_preserve_upper_bits(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "mul", 2, 0xDEADBEEF00000100, 0x10,
                              0x1111111100000000)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF00001000)
                self.assertEqual(machine.regs[tool.RDX], 0x1111111100000000)
                machine = run(tool, "div", 2, 0xDEADBEEF00000105, 16,
                              0x1111111100000000)
                # DX:AX = 0x00000105, /16 -> AX=16, DX=5
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF00000010)
                self.assertEqual(machine.regs[tool.RDX], 0x1111111100000005)
                machine = run(tool, "imul1", 2, 0xDEADBEEF0000FFFE, 3,
                              0x1111111100000000)
                # AX=-2 * 3 = -6 -> DX:AX = 0xFFFF:0xFFFA, CF=OF=0
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF0000FFFA)
                self.assertEqual(machine.regs[tool.RDX], 0x111111110000FFFF)
                self.assertFalse(machine.cf)

    def test_qword_mul_div_imul_control(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "mul", 8, 0x100000000, 0x100000000, 0)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertEqual(machine.regs[tool.RDX], 1)
                self.assertTrue(machine.cf)
                machine = run(tool, "div", 8, 0x105, 16, 0)
                self.assertEqual(machine.regs[tool.RAX], 16)
                self.assertEqual(machine.regs[tool.RDX], 5)
                machine = run(tool, "imul1", 8, (1 << 64) - 2, 3, 0)
                self.assertEqual(machine.regs[tool.RAX], (1 << 64) - 6)
                self.assertEqual(machine.regs[tool.RDX], (1 << 64) - 1)
                self.assertFalse(machine.cf)


if __name__ == "__main__":
    unittest.main()
