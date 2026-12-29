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


class Vexbmi2Tests(unittest.TestCase):
    def test_bzhi(self):
        m = run([0xC4, 0xE2, 0x70, 0xF5, 0xC3],  # bzhi eax, ebx, ecx
                regs={3: 0xDEADBEEF, 1: 8})
        self.assertEqual((m.regs[0], m.cf), (0xEF, False))
        m = run([0xC4, 0xE2, 0x70, 0xF5, 0xC3], regs={3: 0xDEADBEEF, 1: 32})
        self.assertEqual((m.regs[0], m.cf), (0xDEADBEEF, True))

    def test_pdep_pext(self):
        # pdep eax, ebx, ecx: deposit ebx bits at ecx mask positions
        m = run([0xC4, 0xE2, 0x63, 0xF5, 0xC1], regs={3: 0b1011, 1: 0b110101})
        self.assertEqual(m.regs[0], 0b100101)
        # pext eax, ebx, ecx: extract ebx bits at ecx mask positions
        m = run([0xC4, 0xE2, 0x62, 0xF5, 0xC1], regs={3: 0b100101, 1: 0b110101})
        self.assertEqual(m.regs[0], 0b1011)

    def test_mulx_and_shifts(self):
        # mulx eax, ebx, ecx: edx:ecx -> ebx:eax, flags untouched
        m = run([0xC4, 0xE2, 0x63, 0xF6, 0xC1], regs={2: 0x10000000, 1: 0x10})
        self.assertEqual((m.regs[0], m.regs[3]), (0, 1))
        for raw, source, count, result in (
                ([0xC4, 0xE2, 0x71, 0xF7, 0xC3], 3, 4, 48),          # shlx
                ([0xC4, 0xE2, 0x72, 0xF7, 0xC3], 0xFFFFFFF0, 2, 0xFFFFFFFC),  # sarx
                ([0xC4, 0xE2, 0x73, 0xF7, 0xC3], 0xFFFFFFF0, 2, 0x3FFFFFFC)):  # shrx
            m = run(raw, regs={3: source, 1: count})
            self.assertEqual(m.regs[0], result)

    def test_rorx(self):
        m = run([0xC4, 0xE3, 0x7B, 0xF0, 0xC3, 0x05],  # rorx eax, ebx, 5
                regs={3: 0x21})
        self.assertEqual(m.regs[0], 0x08000001)


if __name__ == "__main__":
    unittest.main()
