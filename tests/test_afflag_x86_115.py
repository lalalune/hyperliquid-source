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



class AfflagTests(unittest.TestCase):
    def test_add_sets_af_on_nibble_carry(self):
        m = run([0x00, 0xC8], regs={0: 0x0F, 1: 1})  # add al, cl
        self.assertEqual(m.regs[0] & 0xFF, 0x10)
        self.assertTrue(m.af)
        self.assertNotIn("af", m.unsupported_flags)
        m.step(x86_115.decode(window([0x9F]), 0))  # lahf now succeeds
        self.assertEqual(m.regs[0] >> 8 & 0xFF, 0x12)  # AF + reserved bit

    def test_sub_af_and_no_borrow(self):
        m = run([0x28, 0xC8], regs={0: 0x10, 1: 1})  # sub al, cl
        self.assertEqual((m.regs[0] & 0xFF, m.af, m.cf), (0x0F, True, False))
        m = run([0x28, 0xC8], regs={0: 0x1F, 1: 0x0F})
        self.assertEqual((m.regs[0] & 0xFF, m.af), (0x10, False))

    def test_inc_af_and_logic_af_undefined(self):
        m = run([0xFE, 0xC0], regs={0: 0x0F})  # inc al
        self.assertEqual((m.regs[0] & 0xFF, m.af), (0x10, True))
        m = run([0x20, 0xC8], regs={0: 0xFF, 1: 0x0F})  # and al, cl
        self.assertIn("af", m.unsupported_flags)


if __name__ == "__main__":
    unittest.main()
