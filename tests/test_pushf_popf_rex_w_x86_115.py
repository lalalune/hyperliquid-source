import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def decode(data):
    return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)


class PushfPopfRexWTests(unittest.TestCase):
    """66 48 9C/9D decoded as the 16-bit PUSHF/POPF form: the
    decode used opsize alone, ignoring that REX.W takes
    precedence over the operand-size prefix, as the stack width
    for PUSH/POP in the same decoder already does."""

    def test_widths(self):
        for opcode, name in ((0x9C, "pushf"), (0x9D, "popf")):
            self.assertEqual(decode(bytes([opcode])).width, 8)
            self.assertEqual(decode(bytes([0x66, opcode])).width, 2)
            self.assertEqual(decode(bytes([0x48, opcode])).width, 8)
            row = decode(bytes([0x66, 0x48, opcode]))
            self.assertEqual((row.op, row.width, row.size), (name, 8, 3))

    def test_pushf_popf_step_eight_bytes_with_rex_w(self):
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RSP] = x86_115.STACK_TOP - 0x100
        machine.step(decode(bytes([0x66, 0x48, 0x9C])))
        self.assertEqual(machine.regs[x86_115.RSP],
                         x86_115.STACK_TOP - 0x108)
        self.assertEqual(
            machine.memory.read(machine.regs[x86_115.RSP], 8), 0x202)
        machine.memory.write(machine.regs[x86_115.RSP], 8, 0x401)
        machine.step(decode(bytes([0x66, 0x48, 0x9D])))
        self.assertEqual(machine.regs[x86_115.RSP],
                         x86_115.STACK_TOP - 0x100)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.df)


if __name__ == "__main__":
    unittest.main()
