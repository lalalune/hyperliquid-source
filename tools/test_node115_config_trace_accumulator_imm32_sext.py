#!/usr/bin/env python3
"""With REX.W the accumulator forms sign-extend imm32 to 64 bits, like the 81 /r group."""
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import node115_config_trace as mod  # noqa: E402

BASE = 0x1000


def one(code_hex):
    rows = mod.decode(bytes.fromhex(code_hex), BASE)
    if len(rows) != 1:
        raise AssertionError(f'expected {1!r}, got {len(rows)!r}')
    return rows[0]


class AccumulatorImmediate(unittest.TestCase):
    def test_rexw_alu_rax_imm32_is_sign_extended(self):
        for opcode, kind in (('05', 'add'), ('0d', 'or'), ('25', 'and'),
                             ('2d', 'sub'), ('35', 'xor'), ('3d', 'cmp')):
            with self.subTest(kind=kind):
                row = one('48' + opcode + 'f0ffffff')
                self.assertEqual((row['kind'], row['width'], row['size']), (kind, 64, 6))
                self.assertEqual(row['immediate'], -16)

    def test_rexw_test_rax_imm32_is_sign_extended(self):
        self.assertEqual(one('48a900000080')['immediate'], -0x80000000)

    def test_short_and_group_encodings_agree(self):
        short, group = one('483dffffffff'), one('4881f8ffffffff')       # both cmp rax, -1
        self.assertEqual((short['kind'], short['immediate']), (group['kind'], group['immediate']))

    def test_positive_imm32_unchanged(self):
        self.assertEqual(one('483dffffff7f')['immediate'], 0x7fffffff)

    def test_narrow_forms_unchanged(self):
        self.assertEqual(one('3dffffffff')['immediate'], 0xffffffff)
        self.assertEqual(one('663dffff')['immediate'], 0xffff)
        self.assertEqual(one('a9ffffffff')['immediate'], 0xffffffff)
        self.assertEqual(one('3cff')['immediate'], 0xff)
        self.assertEqual(one('483cff')['immediate'], 0xff)
        self.assertEqual(one('48a8ff')['immediate'], 0xff)

if __name__ == '__main__':
    unittest.main()
