#!/usr/bin/env python3
"""C6/C7 encode MOV only with ModRM.reg = 0; other values must not execute as MOV."""
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import decimal_scaled_u64 as mod  # noqa: E402

VA = 0x1000
X = 0x1122334455667788


class CodeImage:
    def __init__(self, code):
        self.data = code + bytes(16)

    def fetch(self, va):
        return mod.decode(self.data, va - VA, va)

    def read_only(self, va):
        return None


def run(code_hex):
    machine = mod.Machine(CodeImage(bytes.fromhex(code_hex)))
    machine.set_reg(mod.RAX, 0x1122334455667788)
    machine.pc = VA
    machine.step()
    return machine.regs[mod.RAX]


class Group11(unittest.TestCase):
    def test_c6_nonzero_reg_is_not_mov(self):
        for reg in range(1, 7):                                         # all #UD
            with self.subTest(reg=reg), self.assertRaises(mod.ToolError):
                run('c6%02x05' % (0xc0 | reg << 3))

    def test_c7_nonzero_reg_is_not_mov(self):
        for reg in range(1, 7):
            with self.subTest(reg=reg), self.assertRaises(mod.ToolError):
                run('c7%02x05000000' % (0xc0 | reg << 3))

    def test_xabort_and_xbegin_are_not_mov(self):
        for code in ('c6f805', 'c7f805000000'):
            with self.subTest(code=code), self.assertRaises(mod.ToolError):
                run(code)

    def test_mov_forms_unchanged(self):
        self.assertEqual(run('c6c005'), 0x1122334455667705)
        self.assertEqual(run('c7c005000000'), 5)
        self.assertEqual(run('66c7c03412'), 0x1122334455661234)
        self.assertEqual(run('48c7c0ffffffff'), mod.U64)

    def test_rex_r_does_not_change_the_group(self):
        self.assertEqual(run('44c6c005'), 0x1122334455667705)

if __name__ == '__main__':
    unittest.main()
