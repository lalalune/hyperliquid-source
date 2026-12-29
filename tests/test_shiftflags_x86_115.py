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



class ShiftflagsTests(unittest.TestCase):
    def test_shl_cf_of_count1(self):
        m = run([0xD0, 0xE0], regs={0: 0x80})  # shl al, 1
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of), (0, True, True))
        m = run([0xD0, 0xE0], regs={0: 0x40})
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of), (0x80, False, True))
        self.assertNotIn("cf", m.unsupported_flags)
        self.assertNotIn("of", m.unsupported_flags)

    def test_shr_sar_cf_of_count1(self):
        m = run([0xD0, 0xE8], regs={0: 0x01})  # shr al, 1
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of), (0, True, False))
        m = run([0xD0, 0xE8], regs={0: 0x80})
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of), (0x40, False, True))
        m = run([0xD0, 0xF8], regs={0: 0x81})  # sar al, 1
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of), (0xC0, True, False))

    def test_count_bounds_and_zero(self):
        m = run([0x66, 0xC1, 0xE0, 16], regs={0: 0x0001})  # shl ax, 16
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf), (0, True))
        self.assertIn("of", m.unsupported_flags)  # OF only for count 1
        m = run([0x66, 0xC1, 0xE0, 17], regs={0: 0xFFFF})  # shl ax, 17
        self.assertEqual(m.regs[0] & 0xFFFF, 0)
        self.assertIn("cf", m.unsupported_flags)  # CF undefined past width
        machine = x86_115.Machine(None)
        machine.regs[0] = 0x80
        machine.cf = machine.of = True
        machine.step(x86_115.decode(window([0xC0, 0xE0, 0]), 0))  # shl al, 0
        self.assertEqual((machine.cf, machine.of), (True, True))
        self.assertNotIn("cf", machine.unsupported_flags)


if __name__ == "__main__":
    unittest.main()
