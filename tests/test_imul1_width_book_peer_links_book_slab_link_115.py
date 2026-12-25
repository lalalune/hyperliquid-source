import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_links_115  # noqa: E402
import book_slab_link_115  # noqa: E402

TOOLS = (book_peer_links_115, book_slab_link_115)


def run(tool, width, rax, rbx, rdx):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.regs[tool.RDX] = rdx
    machine.step(tool.Insn(0, 2, "imul1", ("r", tool.RBX), width=width))
    return machine


class Imul1WidthTests(unittest.TestCase):
    def test_byte_imul_writes_ax_and_leaves_rdx(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # AL = -2, src = 3 -> AX = -6, upper RAX preserved.
                machine = run(tool, 1, 0x123400FE, 3, 0x99)
                self.assertEqual(machine.regs[tool.RAX], 0x1234FFFA)
                self.assertEqual(machine.regs[tool.RDX], 0x99)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)

    def test_byte_imul_overflow_sets_cf_of(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, 1, 100, 100, 0x99)
                self.assertEqual(machine.regs[tool.RAX], 10000)
                self.assertEqual(machine.regs[tool.RDX], 0x99)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)

    def test_word_imul_writes_dx_ax_preserving_upper(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, 2, 0xDEADBEEF0000FFFE, 3,
                              0x1111111100000000)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF0000FFFA)
                self.assertEqual(machine.regs[tool.RDX], 0x111111110000FFFF)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)

    def test_dword_imul_overflow_writes_edx_eax(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, 4, 0x10000, 0x10000, 0x99)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertEqual(machine.regs[tool.RDX], 1)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)

    def test_qword_imul_unchanged(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, 8, 0xFFFFFFFFFFFFFFFE, 3, 0)
                self.assertEqual(machine.regs[tool.RAX], 0xFFFFFFFFFFFFFFFA)
                self.assertEqual(machine.regs[tool.RDX], 0xFFFFFFFFFFFFFFFF)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)
                machine = run(tool, 8, 0x100000000, 0x100000000, 0)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertEqual(machine.regs[tool.RDX], 1)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)


if __name__ == "__main__":
    unittest.main()
