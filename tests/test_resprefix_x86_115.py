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



class ResprefixTests(unittest.TestCase):
    def test_f2_bsr_reserved(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF2, 0x0F, 0xBD, 0xC3]), 0)
        m = run([0x0F, 0xBD, 0xC3], regs={3: 0x10})       # bsr eax, ebx
        self.assertEqual(m.regs[0], 4)
        m = run([0xF3, 0x0F, 0xBD, 0xC3], regs={3: 0x10})  # lzcnt eax, ebx
        self.assertEqual(m.regs[0], 27)

    def test_f2_f3_movlps_store_reserved(self):
        for prefix in (0xF2, 0xF3):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window([prefix, 0x0F, 0x13, 0x03]), 0)
        for raw in ([0x0F, 0x13, 0x03], [0x66, 0x0F, 0x13, 0x03]):
            m = x86_115.Machine(None)
            m.regs[3] = x86_115.HEAP_BASE
            m.xmm[0] = 0x1122334455667788
            m.step(x86_115.decode(window(raw), 0))
            self.assertEqual(m.memory.read(x86_115.HEAP_BASE, 8),
                             0x1122334455667788)


if __name__ == "__main__":
    unittest.main()
