import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

HEAP = 0x600000000


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, xmm2=0, xmm3=0, regs=None, mem=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    machine.xmm[3] = xmm3
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    if mem is not None:
        machine.regs[0] = HEAP
        machine.memory.write(HEAP, 16, mem)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class VexbroadcastTests(unittest.TestCase):
    def test_broadcast_byte_word(self):
        m = run([0xC4, 0xE2, 0x79, 0x78, 0xC1], xmm1=0x1234)
        self.assertEqual(m.xmm[0], int.from_bytes(bytes([0x34]) * 16, "little"))
        m = run([0xC4, 0xE2, 0x79, 0x79, 0xC1], xmm1=0x12345678)
        self.assertEqual(m.xmm[0], lanes(2, *([0x5678] * 8)))

    def test_broadcast_dword_qword_and_memory_byte(self):
        m = run([0xC4, 0xE2, 0x79, 0x58, 0xC1], xmm1=0xDEADBEEF)
        self.assertEqual(m.xmm[0], lanes(4, *([0xDEADBEEF] * 4)))
        m = run([0xC4, 0xE2, 0x79, 0x59, 0xC1], xmm1=0x1122334455667788)
        self.assertEqual(m.xmm[0], lanes(8, 0x1122334455667788, 0x1122334455667788))
        m = run([0xC4, 0xE2, 0x79, 0x78, 0x00], mem=0x5A)
        self.assertEqual(m.xmm[0], int.from_bytes(bytes([0x5A]) * 16, "little"))


if __name__ == "__main__":
    unittest.main()
