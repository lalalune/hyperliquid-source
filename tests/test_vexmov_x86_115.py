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


class VexmovTests(unittest.TestCase):
    def test_vmovaps_register_and_vmovups_memory(self):
        m = run([0xC5, 0xF8, 0x28, 0xC1], xmm1=0x0123456789ABCDEFFEDCBA9876543210)
        self.assertEqual(m.xmm[0], 0x0123456789ABCDEFFEDCBA9876543210)
        machine = x86_115.Machine(None)
        machine.regs[0] = HEAP + 4  # unaligned is fine for VMOVUPS
        machine.memory.write(HEAP + 4, 16, 0xA5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5)
        machine.step(x86_115.decode(window([0xC5, 0xF8, 0x10, 0x00]), 0))
        self.assertEqual(machine.xmm[0], 0xA5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5)

    def test_vmovdqa_unaligned_faults(self):
        machine = x86_115.Machine(None)
        machine.regs[0] = HEAP + 4
        with self.assertRaises(x86_115.Halt):
            machine.step(x86_115.decode(window([0xC5, 0xF9, 0x6F, 0x00]), 0))
        machine.regs[0] = HEAP
        machine.memory.write(HEAP, 16, 0x11)
        machine.step(x86_115.decode(window([0xC5, 0xF9, 0x6F, 0x00]), 0))
        self.assertEqual(machine.xmm[0], 0x11)

    def test_vzeroupper_keeps_xmm_vzeroall_clears(self):
        m = run([0xC5, 0xF8, 0x77], xmm0=0x1234, xmm1=0x5678)
        self.assertEqual((m.xmm[0], m.xmm[1]), (0x1234, 0x5678))
        m = run([0xC5, 0xFC, 0x77], xmm0=0x1234, xmm1=0x5678)
        self.assertEqual((m.xmm[0], m.xmm[1]), (0, 0))


if __name__ == "__main__":
    unittest.main()
