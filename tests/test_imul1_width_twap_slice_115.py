import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_slice_115 as tool  # noqa: E402


def run(width, rax, rbx, rdx):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.regs[tool.RDX] = rdx
    machine.step(tool.Insn(0, 2, "imul1", ("r", tool.RBX), width=width))
    return machine


class Imul1WidthTests(unittest.TestCase):
    def test_byte_imul_writes_ax_and_leaves_rdx(self):
        machine = run(1, 0x0064, 3, 0x99)
        self.assertEqual(machine.regs[tool.RAX], 0x012C)
        self.assertEqual(machine.regs[tool.RDX], 0x99)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)

    def test_byte_imul_negative_uses_al_only(self):
        machine = run(1, 0x12FE, 3, 0x99)
        self.assertEqual(machine.regs[tool.RAX], 0xFFFA)
        self.assertEqual(machine.regs[tool.RDX], 0x99)
        self.assertFalse(machine.cf)
        self.assertFalse(machine.of)

    def test_word_imul_preserves_upper_bits(self):
        machine = run(2, 0xDEADBEEF00001234, 3, 0x1111111100000099)
        self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF0000369C)
        self.assertEqual(machine.regs[tool.RDX], 0x1111111100000000)
        self.assertFalse(machine.cf)

    def test_qword_imul_still_writes_rdx(self):
        machine = run(8, 0x4000000000000000, 4, 0x99)
        self.assertEqual(machine.regs[tool.RAX], 0)
        self.assertEqual(machine.regs[tool.RDX], 1)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)


if __name__ == "__main__":
    unittest.main()
