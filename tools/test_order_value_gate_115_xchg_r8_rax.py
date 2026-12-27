#!/usr/bin/env python3
"""90 with REX.B is XCHG r8, rAX; only the forms without REX.B are NOP."""
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import order_value_gate_115 as mod  # noqa: E402

A, B = 0x1122334455667788, 0xaabbccddeeff0011
VA = 0x1000


class CodeImage:
    def __init__(self, code):
        self.data = code + bytes(16)

    def fetch(self, va):
        return mod.decode(self.data, va - VA, va)


def run(code_hex):
    code = bytes.fromhex(code_hex)
    machine = mod.Machine(CodeImage(code), 0, 0)
    machine.regs[mod.RAX], machine.regs[8] = mod.const(A), mod.const(B)
    machine.pc = VA
    machine.step()
    if machine.pc != VA + len(code):
        raise AssertionError(f'expected {VA + len(code)!r}, got {machine.pc!r}')
    return machine.regs[mod.RAX].v, machine.regs[8].v


class XchgR8Rax(unittest.TestCase):
    def test_xchg_r8_rax(self):
        self.assertEqual(run('4990'), (B, A))

    def test_xchg_r8d_eax_zero_extends_both(self):
        self.assertEqual(run('4190'), (B & 0xffffffff, A & 0xffffffff))

    def test_xchg_r8w_ax_keeps_upper_bits(self):
        self.assertEqual(run('664190'), (0x1122334455660011, 0xaabbccddeeff7788))

    def test_nop_forms_change_nothing(self):
        for code in ('90', '6690', 'f390', '4890', '0f1f00', '660f1f440000'):
            with self.subTest(code=code):
                self.assertEqual(run(code), (A, B))

if __name__ == '__main__':
    unittest.main()
