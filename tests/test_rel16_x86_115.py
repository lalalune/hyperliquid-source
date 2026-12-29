import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, regs=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))



def decode_at(raw, va):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda v, c: data[v - va:v - va + c], va)


class Rel16Tests(unittest.TestCase):
    def test_call_jmp_jcc_rel16_length_and_target(self):
        row = decode_at([0x66, 0xE8, 0x05, 0x00], 0x1000)       # call rel16
        self.assertEqual((row.op, row.size, row.target), ("call", 4, 0x1009))
        row = decode_at([0x66, 0xE9, 0xFB, 0xFF], 0x1000)       # jmp rel16 -5
        self.assertEqual((row.op, row.size, row.target), ("jmp", 4, 0x0FFF))
        row = decode_at([0x66, 0x0F, 0x84, 0x05, 0x00], 0x1000)  # je rel16
        self.assertEqual((row.op, row.size, row.target), ("jcc", 5, 0x100A))

    def test_rip_truncates_to_16_bits(self):
        row = decode_at([0x66, 0xE9, 0x05, 0x00], 0xFFFE)
        self.assertEqual(row.target, 7)
        row = decode_at([0x66, 0x74, 0x05], 0xFFFE)             # je rel8, 66
        self.assertEqual((row.size, row.target), (3, 6))
        row = decode_at([0x66, 0xEB, 0x05], 0xFFFE)             # jmp rel8, 66
        self.assertEqual((row.size, row.target), (3, 6))

    def test_rel32_forms_unchanged(self):
        row = decode_at([0xE8, 0x05, 0, 0, 0], 0x1000)
        self.assertEqual((row.size, row.target), (5, 0x100A))
        row = decode_at([0x66, 0x48, 0xE9, 0x05, 0, 0, 0], 0x1000)  # REX.W wins
        self.assertEqual((row.size, row.target), (7, 0x100C))
        machine = x86_115.Machine(None)
        self.assertEqual(machine.step(decode_at([0x66, 0xE9, 0x05, 0x00], 0xFFFE)), 7)


if __name__ == "__main__":
    unittest.main()
