import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, rbx):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RBX] = rbx
    machine.step(x86_115.decode(window(raw), 0))
    return machine


class LzcntTests(unittest.TestCase):
    def test_decode_lzcnt_is_not_bsr(self):
        row = x86_115.decode(window([0xF3, 0x48, 0x0F, 0xBD, 0xC3]), 0)
        self.assertEqual((row.op, row.width), ("lzcnt", 8))
        row = x86_115.decode(window([0x48, 0x0F, 0xBD, 0xC3]), 0)
        self.assertEqual((row.op, row.width), ("bsr", 8))

    def test_lzcnt_counts_leading_zeros(self):
        machine = run([0xF3, 0x48, 0x0F, 0xBD, 0xC3], 1)
        self.assertEqual(machine.regs[x86_115.RAX], 63)
        self.assertFalse(machine.cf)
        self.assertFalse(machine.zf)
        machine = run([0xF3, 0x48, 0x0F, 0xBD, 0xC3], 1 << 63)
        self.assertEqual(machine.regs[x86_115.RAX], 0)
        self.assertFalse(machine.cf)
        self.assertTrue(machine.zf)

    def test_lzcnt_of_zero_is_operand_size_with_cf_set(self):
        machine = run([0xF3, 0x48, 0x0F, 0xBD, 0xC3], 0)
        self.assertEqual(machine.regs[x86_115.RAX], 64)
        self.assertTrue(machine.cf)
        self.assertFalse(machine.zf)

    def test_bsr_without_rep_prefix_unchanged(self):
        machine = run([0x48, 0x0F, 0xBD, 0xC3], 1)
        self.assertEqual(machine.regs[x86_115.RAX], 0)
        machine = run([0x48, 0x0F, 0xBD, 0xC3], 1 << 63)
        self.assertEqual(machine.regs[x86_115.RAX], 63)


if __name__ == "__main__":
    unittest.main()
