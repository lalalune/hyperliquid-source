#!/usr/bin/env python3
"""LEA with ModRM.mod = 3 is #UD and must be rejected by the decoder."""
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import re015_spot_mark_codec_115 as mod  # noqa: E402

VA = 0x1000


class CodeImage:
    def __init__(self, code):
        self.bytes = code + bytes(16)

    def read(self, va, n):
        return self.bytes[va - VA:va - VA + n]


def one(code_hex):
    return mod.decode(CodeImage(bytes.fromhex(code_hex)), VA)


class LeaRegisterForm(unittest.TestCase):
    def test_register_source_rejects(self):
        for code in ('8dc0', '488dc1', '668dc8', '4d8dff'):
            with self.subTest(code=code), self.assertRaises(mod.Reject):
                one(code)

    def test_memory_forms_unchanged(self):
        insn = one('488d4708')                                          # lea rax, [rdi+8]
        self.assertEqual((insn.op, insn.size, insn.reg, insn.length), ('lea', 8, 0, 4))
        self.assertEqual(insn.rm, ('mem', 7, None, 1, 8, False))
        insn = one('488d0510000000')                                    # lea rax, [rip+0x10]
        self.assertEqual(insn.rm, ('mem', None, None, 1, VA + 7 + 0x10, True))

    def test_register_forms_of_other_opcodes_unchanged(self):
        self.assertEqual(one('4889c1').op, 'mov')
        self.assertEqual(one('4801c1').op, 'add')


    def test_more_register_forms_reject(self):
        for code in ('8dd8', '488dfa', '668de9', '4c8dc0'):
            with self.subTest(code=code), self.assertRaises(mod.Reject):
                one(code)
        insn = one('488d0510000000')
        self.assertEqual((insn.op, insn.size, insn.reg, insn.length), ('lea', 8, 0, 7))


if __name__ == '__main__':
    unittest.main()
