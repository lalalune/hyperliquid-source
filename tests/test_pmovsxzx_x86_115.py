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


def fbits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class PmovsxzxTests(unittest.TestCase):
    def test_pmovsxbw_and_pmovzxbw(self):
        source = lanes(1, 0x01, 0x80, 0xFF, 0x7F, 0, 0, 0, 0)
        m = run([0x66, 0x0F, 0x38, 0x20, 0xC1], xmm1=source)
        self.assertEqual(m.xmm[0],
                         lanes(2, 0x0001, 0xFF80, 0xFFFF, 0x007F, 0, 0, 0, 0))
        m = run([0x66, 0x0F, 0x38, 0x30, 0xC1], xmm1=source)
        self.assertEqual(m.xmm[0],
                         lanes(2, 0x0001, 0x0080, 0x00FF, 0x007F, 0, 0, 0, 0))

    def test_pmovsxdq_and_pmovzxwd(self):
        m = run([0x66, 0x0F, 0x38, 0x25, 0xC1],
                xmm1=lanes(4, 0x80000001, 0x00000002))
        self.assertEqual(m.xmm[0],
                         lanes(8, 0xFFFFFFFF80000001, 0x0000000000000002))
        m = run([0x66, 0x0F, 0x38, 0x33, 0xC1],
                xmm1=lanes(2, 0x8001, 0x0002, 0xFFFF, 0x0000))
        self.assertEqual(m.xmm[0], lanes(4, 0x8001, 0x0002, 0xFFFF, 0))

    def test_memory_source_reads_only_consumed_bytes(self):
        m = x86_115.Machine(None)
        at = x86_115.HEAP_BASE + x86_115.HEAP_SIZE - 8
        m.regs[3] = at
        m.memory.put_bytes(at, bytes((1, 0x80, 0xFF, 0x7F, 0, 0, 0, 0)))
        m.step(x86_115.decode(window([0x66, 0x0F, 0x38, 0x20, 0x03]), 0))
        self.assertEqual(m.xmm[0],
                         lanes(2, 0x0001, 0xFF80, 0xFFFF, 0x007F, 0, 0, 0, 0))


if __name__ == "__main__":
    unittest.main()
