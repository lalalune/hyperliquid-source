#!/usr/bin/env python3
"""A 32-bit register shift whose masked count is 0 still zero-extends into bits 63:32."""
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import node115_blst_field_ops as mod  # noqa: E402

X = 0x1122334455667788


def run(code_hex, reg=0, value=0x1122334455667788, cf=0, zf=0):
    cpu = mod.Cpu(bytes.fromhex(code_hex), mod.Memory())
    cpu.regs[reg] = value
    cpu.cf, cpu.zf, cpu.sf, cpu.of = cf, zf, 1, 1
    cpu.rip = mod.CODE_BASE
    cpu.step()
    return cpu


class ShiftCountZero(unittest.TestCase):
    def test_r32_count_zero_zero_extends(self):
        for code in ('c1e000', 'c1e800', 'c1f800'):     # shl / shr / sar eax, 0
            with self.subTest(code=code):
                self.assertEqual(run(code).regs[0], 0x55667788)

    def test_r32_count_masked_to_zero_zero_extends(self):
        self.assertEqual(run('c1e020').regs[0], 0x55667788)             # shl eax, 32
        self.assertEqual(run('41c1e020', reg=8).regs[8], 0x55667788)    # shl r8d, 32

    def test_count_zero_leaves_flags(self):
        cpu = run('c1e000', cf=1, zf=1)
        self.assertEqual((cpu.cf, cpu.zf, cpu.sf, cpu.of), (1, 1, 1, 1))

    def test_r64_count_zero_is_unchanged(self):
        self.assertEqual(run('48c1e000').regs[0], 0x1122334455667788)
        self.assertEqual(run('48c1e040').regs[0], 0x1122334455667788)

    def test_nonzero_counts_unchanged(self):
        cpu = run('c1e004')
        self.assertEqual((cpu.regs[0], cpu.cf), (0x56677880, 1))
        self.assertEqual(run('48c1e804').regs[0], 0x1122334455667788 >> 4)

if __name__ == '__main__':
    unittest.main()
