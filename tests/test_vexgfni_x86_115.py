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



class VexgfniTests(unittest.TestCase):
    def test_gf2p8mulb(self):
        # GF(2^8) with AES polynomial: 0x57 * 0x83 = 0xc1 (FIPS-197)
        m = run([0xC4, 0xE2, 0x71, 0xCF, 0xC2],
                xmm1=int.from_bytes(bytes([0x57, 0x02, 0, 1] + [0] * 12), "little"),
                xmm2=int.from_bytes(bytes([0x83, 0x87, 0xFF, 0xFF] + [0] * 12), "little"))
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF,
                         int.from_bytes(bytes([0xC1, 0x15, 0, 0xFF]), "little"))

    def test_affine_and_affineinv(self):
        # Identity matrix rows give byte ^ imm8; inverse form maps
        # 0x01 -> 0x01 and 0x00 -> 0x00 before the transform.
        identity = int.from_bytes(bytes([0x80, 0x40, 0x20, 0x10,
                                         0x08, 0x04, 0x02, 0x01]), "little")
        matrix = identity | identity << 64
        m = run([0xC4, 0xE3, 0xF1, 0xCE, 0xC2, 0x63],
                xmm1=int.from_bytes(bytes([0x00, 0xFF] + [0] * 14), "little"),
                xmm2=matrix)
        self.assertEqual(m.xmm[0] & 0xFFFF, 0x63 | 0x9C << 8)
        m = run([0xC4, 0xE3, 0xF1, 0xCF, 0xC2, 0x63],
                xmm1=int.from_bytes(bytes([0x01, 0x00] + [0] * 14), "little"),
                xmm2=matrix)
        self.assertEqual(m.xmm[0] & 0xFFFF, 0x62 | 0x63 << 8)


if __name__ == "__main__":
    unittest.main()
