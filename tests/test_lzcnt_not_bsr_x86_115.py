import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def run(op, width, rax, rbx):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RAX] = rax
    machine.regs[x86_115.RBX] = rbx
    machine.unsupported_flags = {"cf", "zf", "of", "sf", "pf"}
    machine.step(x86_115.Insn(0, 5, op, ("r", x86_115.RAX),
                              ("r", x86_115.RBX), width=width))
    return machine


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class LzcntTests(unittest.TestCase):
    def test_decode_lzcnt_is_not_bsr(self):
        row = x86_115.decode(window([0xF3, 0x48, 0x0F, 0xBD, 0xC3]), 0)
        self.assertEqual((row.op, row.width), ("lzcnt", 8))
        row = x86_115.decode(window([0x48, 0x0F, 0xBD, 0xC3]), 0)
        self.assertEqual((row.op, row.width), ("bsr", 8))

    def test_lzcnt_counts_leading_zeros(self):
        machine = run("lzcnt", 8, 0, 1)
        self.assertEqual(machine.regs[x86_115.RAX], 63)
        self.assertFalse(machine.cf)
        self.assertFalse(machine.zf)
        self.assertNotIn("cf", machine.unsupported_flags)
        self.assertNotIn("zf", machine.unsupported_flags)
        self.assertIn("of", machine.unsupported_flags)
        machine = run("lzcnt", 8, 0, 1 << 63)
        self.assertEqual(machine.regs[x86_115.RAX], 0)
        self.assertFalse(machine.cf)
        self.assertTrue(machine.zf)

    def test_lzcnt_of_zero_is_operand_size_with_cf_set(self):
        machine = run("lzcnt", 8, 0xDEADBEEF, 0)
        self.assertEqual(machine.regs[x86_115.RAX], 64)
        self.assertTrue(machine.cf)
        self.assertFalse(machine.zf)
        self.assertTrue(machine.condition(0x2))  # jc reads the defined CF

    def test_lzcnt_widths_and_bsr_control(self):
        machine = run("lzcnt", 4, 0xDEADBEEF12345678, 0xFFFFFFFF0000FFFF)
        self.assertEqual(machine.regs[x86_115.RAX], 16)
        machine = run("lzcnt", 2, 0xDEADBEEF12345678, 0xFFFFFFFFFFFF00FF)
        self.assertEqual(machine.regs[x86_115.RAX], 0xDEADBEEF12340008)
        machine = run("bsr", 8, 0, 0x10)
        self.assertEqual(machine.regs[x86_115.RAX], 4)


if __name__ == "__main__":
    unittest.main()
