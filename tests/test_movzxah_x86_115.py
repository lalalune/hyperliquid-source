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



class MovzxahTests(unittest.TestCase):
    def test_movzx_movsx_high_byte_source(self):
        row = x86_115.decode(window([0x0F, 0xB6, 0xC4]), 0)  # movzx eax, ah
        self.assertEqual(row.b, ("h", 0))
        m = run([0x0F, 0xB6, 0xC4], regs={0: 0x1234, 1: 0xFF})
        self.assertEqual(m.regs[0], 0x12)
        m = run([0x0F, 0xBE, 0xCC], regs={0: 0x8000})        # movsx ecx, ah
        self.assertEqual(m.regs[1], 0xFFFFFF80)
        m = run([0x0F, 0xB6, 0xC7], regs={3: 0x7F00})        # movzx eax, bh
        self.assertEqual(m.regs[0], 0x7F)
        m = run([0x66, 0x0F, 0xBE, 0xC4], regs={0: 0x11228344})  # movsx ax, ah
        self.assertEqual(m.regs[0], 0x1122FF83)

    def test_rex_form_is_spl_not_ah(self):
        m = run([0x40, 0x0F, 0xB6, 0xC4], regs={4: 0x1234})  # movzx eax, spl
        self.assertEqual(m.regs[0], 0x34)
        m = run([0x0F, 0xB7, 0xC4], regs={4: 0x1234})        # movzx eax, sp
        self.assertEqual(m.regs[0], 0x1234)


if __name__ == "__main__":
    unittest.main()
