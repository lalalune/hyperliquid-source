#!/usr/bin/env python3
"""IMUL r, r/m, imm32 sets CF and OF together when the signed product is truncated."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bloom_legacy_probe115 as mod  # noqa: E402

VA = 0x1000


class CodeImage:
    relative = {}

    def __init__(self, code):
        self.bytes = code + bytes(32)

    def code(self, va, size):
        return self.bytes[va - VA:va - VA + size]


def run(code_hex, rcx, cf=False):
    machine = mod.Machine(CodeImage(bytes.fromhex(code_hex)))
    machine.regs[1], machine.cf, machine.of = rcx, cf, False
    machine.step(VA)
    return machine


IMUL64_BY_2, IMUL64_BY_M1 = '4869c102000000', '4869c1ffffffff'          # imul rax, rcx, imm
IMUL32_BY_2 = '69c102000000'                                            # imul eax, ecx, 2


class ImulImmediateFlags(unittest.TestCase):
    def test_truncated_product_sets_cf_and_of(self):
        for code, rcx in ((IMUL64_BY_2, 1 << 62), (IMUL32_BY_2, 1 << 30), (IMUL64_BY_M1, 1 << 63)):
            with self.subTest(code=code, rcx=rcx):
                machine = run(code, rcx)
                self.assertEqual((machine.cf, machine.of), (True, True))

    def test_exact_product_clears_stale_cf(self):
        for code, rcx in ((IMUL64_BY_2, 5), (IMUL64_BY_M1, 5), (IMUL32_BY_2, 0xffffffff)):
            with self.subTest(code=code, rcx=rcx):
                machine = run(code, rcx, cf=True)
                self.assertEqual((machine.cf, machine.of), (False, False))

    def test_products_unchanged(self):
        self.assertEqual(run(IMUL64_BY_2, 1 << 62).regs[0], 1 << 63)
        self.assertEqual(run(IMUL64_BY_M1, 5).regs[0], mod.M64 - 4)
        self.assertEqual(run(IMUL32_BY_2, 0xffffffff).regs[0], 0xfffffffe)

if __name__ == '__main__':
    unittest.main()
