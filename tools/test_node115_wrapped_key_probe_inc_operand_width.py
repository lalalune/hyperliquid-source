#!/usr/bin/env python3
"""FF /0 (INC r/m) uses the operand size; only the near CALL/JMP forms default to 64 bits."""
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import node115_wrapped_key_probe as mod  # noqa: E402

def one(code_hex):
    rows = mod.decode(bytes.fromhex(code_hex), 0x1000)
    if len(rows) != 1:
        raise AssertionError(f'expected {1!r}, got {len(rows)!r}')
    return rows[0]['op'], rows[0]['args']


class IncWidth(unittest.TestCase):
    def test_inc_without_rexw_is_32_bit(self):
        self.assertEqual(one('ffc0'), ('inc', ['eax']))
        self.assertEqual(one('41ffc1'), ('inc', ['r9d']))
        self.assertEqual(one('ff4708'), ('inc', ['m32[rdi+8]']))

    def test_inc_with_rexw_is_64_bit(self):
        self.assertEqual(one('48ffc0'), ('inc', ['rax']))
        self.assertEqual(one('48ff4708'), ('inc', ['m64[rdi+8]']))

    def test_near_indirect_branches_stay_64_bit(self):
        self.assertEqual(one('ffd0'), ('call_indirect', ['rax']))
        self.assertEqual(one('ffe1'), ('jmp_indirect', ['rcx']))
        self.assertEqual(one('ff5708'), ('call_indirect', ['m64[rdi+8]']))
        self.assertEqual(one('41ffd4'), ('call_indirect', ['r12']))

    def test_unsupported_and_truncated_forms_still_reject(self):
        for code in ('ffc8', 'fff0', 'ff'):                             # dec, push, truncated
            with self.subTest(code=code), self.assertRaises(ValueError):
                mod.decode(bytes.fromhex(code), 0x1000)

if __name__ == '__main__':
    unittest.main()
