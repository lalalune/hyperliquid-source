import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115  # noqa: E402
import funding_rate115  # noqa: E402

TOOLS = (bole_rate115, funding_rate115)


def run_bsr(tool, width, rax, rbx, zf):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.zf = zf
    machine.step(tool.Insn(0, 4, "bsr", ("r", tool.RAX), ("r", tool.RBX),
                           width=width))
    return machine


class BsrZfTests(unittest.TestCase):
    def test_bsr_nonzero_clears_stale_zf(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run_bsr(tool, 8, 0, 0x10, zf=True)
                self.assertEqual(machine.regs[tool.RAX], 4)
                self.assertFalse(machine.zf)
                self.assertFalse(machine.condition(4))  # sete/je condition

    def test_bsr_zero_sets_zf_and_keeps_destination(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run_bsr(tool, 8, 0xDEADBEEF, 0, zf=False)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF)
                self.assertTrue(machine.zf)
                self.assertTrue(machine.condition(4))

    def test_bsr_widths(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run_bsr(tool, 4, 0xDEADBEEF12345678,
                                  0xFFFFFFFF0000FFFF, zf=True)
                self.assertEqual(machine.regs[tool.RAX], 15)
                self.assertFalse(machine.zf)
                machine = run_bsr(tool, 2, 0xDEADBEEF12345678,
                                  0xFFFFFFFFFFFF0000, zf=False)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF12345678)
                self.assertTrue(machine.zf)

    def test_f3_prefix_is_lzcnt_not_bsr(self):
        # F3 48 0F BD C3: lzcnt %rbx,%rax. Without F3 it is bsr.
        code = bytes.fromhex("f3480fbdc3") + b"\x90" * 16
        for tool in TOOLS:
            for source, count, carry, zero in (
                    (0, 64, True, False), (0x10, 59, False, False),
                    (1 << 63, 0, False, True)):
                with self.subTest(tool=tool.__name__, source=source):
                    row = tool.decode(lambda va, n: code[va:va + n], 0)
                    self.assertEqual((row.op, row.next), ("lzcnt", 5))
                    machine = tool.Machine(None)
                    machine.regs[tool.RBX] = source
                    machine.step(row)
                    self.assertEqual(machine.regs[tool.RAX], count)
                    self.assertEqual((machine.cf, machine.zf), (carry, zero))
            plain = tool.decode(lambda va, n: code[1:][va:va + n], 0)
            self.assertEqual(plain.op, "bsr")


if __name__ == "__main__":
    unittest.main()
