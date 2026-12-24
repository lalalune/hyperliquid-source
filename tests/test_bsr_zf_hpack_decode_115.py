import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_hpack_decode_115 as tool  # noqa: E402


def run_bsr(width, rax, rbx, zf):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.zf = zf
    machine.step(tool.Insn(0, 4, "bsr", ("r", tool.RAX), ("r", tool.RBX),
                           width=width))
    return machine


class BsrZfTests(unittest.TestCase):
    def test_bsr_nonzero_clears_stale_zf(self):
        # e.g. cmp of equal values (ZF=1), then bsr rax, rbx with
        # rbx=0x10: rax=4 and ZF must clear, so a following sete/je
        # is not taken. The old code left ZF stale at 1.
        machine = run_bsr(8, 0, 0x10, zf=True)
        self.assertEqual(machine.regs[tool.RAX], 4)
        self.assertFalse(machine.zf)
        self.assertFalse(machine.condition(4))  # sete/je condition

    def test_bsr_zero_sets_zf_and_keeps_destination(self):
        machine = run_bsr(8, 0xDEADBEEF, 0, zf=False)
        self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF)
        self.assertTrue(machine.zf)
        self.assertTrue(machine.condition(4))

    def test_bsr_widths(self):
        machine = run_bsr(4, 0xDEADBEEF12345678, 0xFFFFFFFF0000FFFF,
                          zf=True)
        self.assertEqual(machine.regs[tool.RAX], 15)
        self.assertFalse(machine.zf)
        machine = run_bsr(2, 0xDEADBEEF12345678, 0xFFFFFFFFFFFF0000,
                          zf=False)
        self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF12345678)
        self.assertTrue(machine.zf)


if __name__ == "__main__":
    unittest.main()
