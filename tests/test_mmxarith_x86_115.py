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


def run(raw, xmm0=0, xmm1=0, regs=None, xmm2=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def lanes(*values):
    return sum(value << (32 * index)
               for index, value in enumerate(values))


def halts(case, raw, size):
    row = x86_115.decode(window(raw), 0)
    case.assertEqual(row.size, size)
    with case.assertRaises(x86_115.Halt):
        x86_115.Machine(None).step(row)


class MmxarithTests(unittest.TestCase):
    def test_decode_and_halt(self):
        halts(self, [0x0F, 0xD4, 0xC1], 3)  # paddq mm0, mm1
        halts(self, [0x0F, 0xDB, 0xC1], 3)  # pand mm0, mm1
        halts(self, [0x0F, 0xE0, 0xC1], 3)  # pavgb mm0, mm1
        halts(self, [0x0F, 0xF4, 0xC1], 3)  # pmuludq mm0, mm1
        halts(self, [0x0F, 0xFB, 0xC1], 3)  # psubq mm0, mm1
        halts(self, [0x0F, 0xFC, 0x00], 3)  # paddb mm0, [rax]


if __name__ == "__main__":
    unittest.main()
