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



class VexmpsadbwTests(unittest.TestCase):
    def test_imm0(self):
        left = int.from_bytes(bytes(range(16)), "little")
        right = int.from_bytes(bytes([10] * 16), "little")
        m = run([0xC4, 0xE3, 0x71, 0x42, 0xC2, 0x00], xmm1=left, xmm2=right)
        want = [sum(abs((j + k) - 10) for k in range(4)) for j in range(8)]
        self.assertEqual(m.xmm[0], lanes(2, *want))

    def test_imm_selects_offsets(self):
        left = int.from_bytes(bytes(range(16)), "little")
        right = int.from_bytes(bytes(range(16, 32)), "little")
        m = run([0xC4, 0xE3, 0x71, 0x42, 0xC2, 0x05], xmm1=left, xmm2=right)
        want = [sum(abs((4 + j + k) - (20 + k)) for k in range(4)) for j in range(8)]
        self.assertEqual(m.xmm[0], lanes(2, *want))


if __name__ == "__main__":
    unittest.main()
