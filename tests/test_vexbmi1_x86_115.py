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


def run(raw, xmm0=0, xmm1=0, xmm2=0, regs=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(size, *values):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


HEAP = 0x600000000


class Vexbmi1Tests(unittest.TestCase):
    def test_andn_32_and_64(self):
        m = run([0xC4, 0xE2, 0x60, 0xF2, 0xC1],  # andn eax, ebx, ecx
                regs={0: 0xDEAD000000000000, 3: 0x0F0F0F0F, 1: 0xFFFFFFFF})
        self.assertEqual(m.regs[0], 0xF0F0F0F0)
        self.assertFalse(m.cf or m.of or m.zf)
        m = run([0xC4, 0xE2, 0xE0, 0xF2, 0xC1],  # andn rax, rbx, rcx
                regs={3: 0xFF, 1: 0x1234})
        self.assertEqual(m.regs[0], 0x1200)

    def test_bextr(self):
        m = run([0xC4, 0xE2, 0x70, 0xF7, 0xC3],  # bextr eax, ebx, ecx
                regs={3: 0xDEADBEEF, 1: 8 | 8 << 8})
        self.assertEqual(m.regs[0], 0xBE)
        m = run([0xC4, 0xE2, 0x70, 0xF7, 0xC3],
                regs={3: 0xDEADBEEF, 1: 40 | 8 << 8})
        self.assertEqual(m.regs[0], 0)

    def test_bls_family_and_flags(self):
        cases = (([0xC4, 0xE2, 0x78, 0xF3, 0xDB], 0xC, 4, True),    # blsi
                 ([0xC4, 0xE2, 0x78, 0xF3, 0xD3], 8, 0xF, False),  # blsmsk
                 ([0xC4, 0xE2, 0x78, 0xF3, 0xCB], 0xC, 8, False),  # blsr
                 ([0xC4, 0xE2, 0x78, 0xF3, 0xDB], 0, 0, False),
                 ([0xC4, 0xE2, 0x78, 0xF3, 0xD3], 0, 0xFFFFFFFF, True),
                 ([0xC4, 0xE2, 0x78, 0xF3, 0xCB], 0, 0, True))
        for raw, source, result, cf in cases:
            m = run(raw, regs={3: source})
            self.assertEqual(m.regs[0], result)
            self.assertEqual(m.cf, cf)
            self.assertEqual(m.zf, result == 0)

    def test_vex_not_at_start_rejected(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x66, 0xC4, 0xE2, 0x60, 0xF2, 0xC1]), 0)


if __name__ == "__main__":
    unittest.main()
