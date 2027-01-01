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


def singles(*values):
    return lanes(4, *[f32(v) for v in values])


def doubles(*values):
    return lanes(8, *[f64(v) for v in values])



class EvexpmaddTests(unittest.TestCase):
    def test_vpmaddwd(self):
        m = run([98, 241, 117, 8, 245, 194], xmm1=lanes(2, 1, 2, 3, 4, 0, 0, 0, 0),
                xmm2=lanes(2, 10, 20, 30, 40, 0, 0, 0, 0))
        self.assertEqual(m.xmm[0], lanes(4, 50, 250, 0, 0))

    def test_vpsadbw(self):
        m = run([98, 241, 117, 8, 246, 194], xmm1=lanes(1, *([10] * 16)),
                xmm2=lanes(1, *([7] * 8), *([12] * 8)))
        self.assertEqual(m.xmm[0], lanes(8, 24, 16))


    def test_vpmaddubsw(self):
        m = run([98, 242, 117, 8, 4, 194],
                xmm1=lanes(1, 2, 3, 255, 255, *([0] * 12)),
                xmm2=lanes(1, 10, 0xFF, 127, 127, *([0] * 12)))
        self.assertEqual(m.xmm[0], lanes(2, 17, 32767, *([0] * 6)))

    def test_evex_reserved_bits_rejected(self):
        base = [98, 241, 117, 8, 245, 194]
        for raw in ([98, 245, 117, 8, 245, 194],
                    [98, 249, 117, 8, 245, 194],
                    [98, 241, 113, 8, 245, 194]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)
        self.assertEqual(x86_115.decode(window(base), 0).op, "vevexpmadd")


if __name__ == "__main__":
    unittest.main()
