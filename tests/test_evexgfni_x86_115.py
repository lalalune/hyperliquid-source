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



class EvexgfniTests(unittest.TestCase):
    def test_vgf2p8mulb_aes_example(self):
        # GF(2^8) product 0x57 * 0x83 = 0xC1 (FIPS-197 example).
        m = run([98, 242, 117, 8, 207, 194], xmm1=lanes(1, 0x57, *([0] * 15)),
                xmm2=lanes(1, 0x83, *([0] * 15)))
        self.assertEqual(m.xmm[0] & 0xFF, 0xC1)

    def test_vgf2p8affineqb_identity_matrix(self):
        identity = sum(1 << (8 * i + i) for i in range(8))
        matrix = identity | identity << 64
        m = run([98, 243, 245, 8, 206, 194, 99],
                xmm1=lanes(1, 0x53, *([0] * 15)), xmm2=matrix)
        self.assertEqual(m.xmm[0] & 0xFF, 0x53 ^ 0x63)
        self.assertEqual((m.xmm[0] >> 8) & 0xFF, 0x63)


if __name__ == "__main__":
    unittest.main()
