#!/usr/bin/env python3
"""MUL r/m64 writes the high half of the 128-bit product to RDX."""
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import pdi_name_lookup115 as mod  # noqa: E402

FACTOR = 0xfedcba9876543210


def lookup(code_hex, factor=FACTOR, suffix_len=0x99):
    """Run a snippet with [rsi] = factor; returns the four words written at [rdi]."""
    code = bytes.fromhex(code_hex)
    insns = mod.decode_body(code, mod.BODY_START, mod.BODY_START + len(code))
    fixture = mod.Fixture([], factor.to_bytes(8, 'little'), 0, suffix_len_override=suffix_len)
    out = mod.run_body(insns, fixture, {})['out']
    return [int.from_bytes(out[i:i + 8], 'little') for i in range(0, 32, 8)]


STORE = '488907' '48895708' 'c3'        # mov [rdi], rax; mov [rdi+8], rdx; ret


class MulHighHalf(unittest.TestCase):
    def test_high_half_goes_to_rdx(self):
        low, high = lookup('488b06' '48f726' + STORE)[:2]               # rax = [rsi]; mul [rsi]
        self.assertEqual((high << 64) | low, 0xfedcba9876543210 * 0xfedcba9876543210)

    def test_small_product_clears_rdx(self):
        low, high = lookup('b806000000' '48f726' + STORE, factor=7)[:2]
        self.assertEqual((low, high), (42, 0))

    def test_low_half_and_overflow_flag_unchanged(self):
        self.assertEqual(lookup('488b06' '48f726' '488907' 'c3')[0], 0xfedcba9876543210 * 0xfedcba9876543210 & mod.M64)
        jump = '48f726' '0f8203000000' '488907' 'c3'                    # jb skips the store on CF=1
        self.assertEqual(lookup('488b06' + jump)[0], 0xaaaaaaaaaaaaaaaa)
        self.assertEqual(lookup('b806000000' + jump, factor=7)[0], 42)

    def test_rdx_is_untouched_without_mul(self):
        self.assertEqual(lookup(STORE)[1], 0x99)

if __name__ == '__main__':
    unittest.main()
