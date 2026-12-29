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



class VexmovntTests(unittest.TestCase):
    def test_stores(self):
        value = 0x112233445566778899AABBCCDDEEFF00
        for raw in ([0xC5, 0xF9, 0xE7, 0x00], [0xC5, 0xF8, 0x2B, 0x00],
                    [0xC5, 0xF9, 0x2B, 0x00]):
            m = run(raw, xmm0=value, mem=0)
            self.assertEqual(m.memory.read(HEAP, 16), value)

    def test_movntdqa_load_and_register_refused(self):
        value = 0xFFEEDDCCBBAA99887766554433221100
        m = run([0xC4, 0xE2, 0x79, 0x2A, 0x00], mem=value)
        self.assertEqual(m.xmm[0], value)
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xC5, 0xF9, 0xE7, 0xC0]), 0)


if __name__ == "__main__":
    unittest.main()
