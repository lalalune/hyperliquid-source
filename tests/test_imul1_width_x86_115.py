import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def decode(data):
    return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)


class Imul1WidthTests(unittest.TestCase):
    """One-operand IMUL (F6/F7 /5) halted at every width except
    64-bit, although MUL/DIV/IDIV in the same interpreter model
    the byte/word/dword forms: AX = AL * src8, DX:AX and EDX:EAX
    for the wider forms, CF/OF set when the upper half is not the
    sign extension of the lower half."""

    def test_byte(self):
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RAX] = 0x1122334455667700 | 100
        machine.regs[x86_115.RCX] = 3
        machine.step(decode(bytes([0xF6, 0xE9])))  # imul cl
        self.assertEqual(machine.regs[x86_115.RAX] & 0xFFFF, 300)
        self.assertEqual(machine.regs[x86_115.RAX] >> 16, 0x112233445566)
        self.assertTrue(machine.cf and machine.of)

    def test_word(self):
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RAX] = 0xAABBCCDDEEFF0000 | ((-1000) & 0xFFFF)
        machine.regs[x86_115.RDX] = 0x1122334455667788
        machine.regs[x86_115.RCX] = 40
        machine.step(decode(bytes([0x66, 0xF7, 0xE9])))  # imul cx
        product = -40000 & 0xFFFFFFFF
        self.assertEqual(machine.regs[x86_115.RAX] & 0xFFFF, product & 0xFFFF)
        self.assertEqual(machine.regs[x86_115.RDX] & 0xFFFF, product >> 16)
        self.assertEqual(machine.regs[x86_115.RAX] >> 16, 0xAABBCCDDEEFF)
        self.assertEqual(machine.regs[x86_115.RDX] >> 16, 0x112233445566)
        self.assertTrue(machine.cf and machine.of)

    def test_dword_and_qword(self):
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RAX] = 100000
        machine.regs[x86_115.RCX] = 100000
        machine.step(decode(bytes([0xF7, 0xE9])))  # imul ecx
        self.assertEqual(machine.regs[x86_115.RAX], 10**10 & 0xFFFFFFFF)
        self.assertEqual(machine.regs[x86_115.RDX], 10**10 >> 32)
        self.assertTrue(machine.cf and machine.of)
        machine.regs[x86_115.RAX] = (-6) & ((1 << 64) - 1)
        machine.regs[x86_115.RCX] = 7
        machine.step(decode(bytes([0x48, 0xF7, 0xE9])))  # imul rcx
        self.assertEqual(machine.regs[x86_115.RAX], (-42) & ((1 << 64) - 1))
        self.assertEqual(machine.regs[x86_115.RDX], (1 << 64) - 1)
        self.assertFalse(machine.cf or machine.of)


if __name__ == "__main__":
    unittest.main()
