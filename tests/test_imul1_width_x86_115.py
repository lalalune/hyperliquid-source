import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def run(data, rax, rcx, rdx=0):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RAX] = rax
    machine.regs[x86_115.RCX] = rcx
    machine.regs[x86_115.RDX] = rdx
    machine.step(x86_115.decode(lambda va, n: (data + bytes(16))[:n], 0x1000))
    return machine


class Imul1WidthTests(unittest.TestCase):
    """One-operand IMUL (F6/F7 /5) halted at every width except
    64-bit, although MUL in the same interpreter models the
    byte/word/dword forms: AX = AL * src8, DX:AX, EDX:EAX,
    CF/OF set when the upper half is not the sign extension."""

    def test_byte(self):
        m = run(bytes([0xF6, 0xE9]), 0x1122334455667700 | 100, 3)
        self.assertEqual(m.regs[x86_115.RAX] & 0xFFFF, 300)
        self.assertEqual(m.regs[x86_115.RAX] >> 16, 0x112233445566)
        self.assertTrue(m.cf and m.of)

    def test_word(self):
        m = run(bytes([0x66, 0xF7, 0xE9]),
                0xAABBCCDDEEFF0000 | ((-1000) & 0xFFFF), 40,
                0x1122334455667788)
        product = -40000 & 0xFFFFFFFF
        self.assertEqual(m.regs[x86_115.RAX] & 0xFFFF, product & 0xFFFF)
        self.assertEqual(m.regs[x86_115.RDX] & 0xFFFF, product >> 16)
        self.assertEqual(m.regs[x86_115.RAX] >> 16, 0xAABBCCDDEEFF)
        self.assertEqual(m.regs[x86_115.RDX] >> 16, 0x112233445566)
        self.assertTrue(m.cf and m.of)

    def test_dword_and_qword(self):
        m = run(bytes([0xF7, 0xE9]), 100000, 100000)
        self.assertEqual(m.regs[x86_115.RAX], 10**10 & 0xFFFFFFFF)
        self.assertEqual(m.regs[x86_115.RDX], 10**10 >> 32)
        self.assertTrue(m.cf and m.of)
        m = run(bytes([0x48, 0xF7, 0xE9]), (-6) & ((1 << 64) - 1), 7)
