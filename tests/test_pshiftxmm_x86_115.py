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



class PshiftxmmTests(unittest.TestCase):
    def test_word_shifts_by_xmm_count(self):
        src = lanes(2, 0x8001, 0x4002, 0x00FF, 0x1234, 1, 2, 3, 4)
        m = run([0x66, 0x0F, 0xF1, 0xC1], xmm0=src, xmm1=2)   # psllw xmm0, xmm1
        self.assertEqual(m.xmm[0], lanes(2, 0x0004, 0x0008, 0x03FC, 0x48D0, 4, 8, 12, 16))
        m = run([0x66, 0x0F, 0xD1, 0xC1], xmm0=src, xmm1=4)   # psrlw
        self.assertEqual(m.xmm[0] & 0xFFFF, 0x0800)
        m = run([0x66, 0x0F, 0xE1, 0xC1], xmm0=src, xmm1=4)   # psraw
        self.assertEqual(m.xmm[0] & 0xFFFF, 0xF800)
        m = run([0x66, 0x0F, 0xD1, 0xC1], xmm0=src, xmm1=16)  # count >= 16
        self.assertEqual(m.xmm[0], 0)
        m = run([0x66, 0x0F, 0xE1, 0xC1], xmm0=src, xmm1=99)  # psraw saturates sign
        self.assertEqual(m.xmm[0] & 0xFFFF, 0xFFFF)
        self.assertEqual((m.xmm[0] >> 16) & 0xFFFF, 0)

    def test_dword_qword_shifts_by_xmm_count(self):
        src = lanes(4, 0x80000001, 0x40000002, 3, 4)
        m = run([0x66, 0x0F, 0xF2, 0xC1], xmm0=src, xmm1=1)   # pslld
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x00000002)
        m = run([0x66, 0x0F, 0xF2, 0xC1], xmm0=src, xmm1=32)  # count >= 32
        self.assertEqual(m.xmm[0], 0)
        m = run([0x66, 0x0F, 0xE2, 0xC1], xmm0=src, xmm1=4)   # psrad
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0xF8000000)
        m = run([0x66, 0x0F, 0xD2, 0xC1], xmm0=src, xmm1=4)   # psrld
        self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x08000000)
        q = lanes(8, 0x8000000000000001, 2)
        m = run([0x66, 0x0F, 0xF3, 0xC1], xmm0=q, xmm1=1)     # psllq
        self.assertEqual(m.xmm[0], lanes(8, 2, 4))
        m = run([0x66, 0x0F, 0xF3, 0xC1], xmm0=q, xmm1=64)    # count >= 64
        self.assertEqual(m.xmm[0], 0)
        m = run([0x66, 0x0F, 0xD3, 0xC1], xmm0=q, xmm1=4)     # psrlq
        self.assertEqual(m.xmm[0] & ((1 << 64) - 1), 0x0800000000000000)
        # Only the low qword of the count operand is used.
        m = run([0x66, 0x0F, 0xF1, 0xC1], xmm0=lanes(2, 1, 0, 0, 0, 0, 0, 0, 0),
                xmm1=(999 << 64) | 3)
        self.assertEqual(m.xmm[0] & 0xFFFF, 8)

    def test_decode_memory_form_and_plain_rejected(self):
        row = x86_115.decode(window([0x66, 0x0F, 0xF1, 0x00]), 0)  # psllw xmm0, [rax]
        self.assertEqual((row.op, row.size, row.width), ("psllw", 4, 16))
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0xF1, 0xC1]), 0)  # plain MMX form, not this


if __name__ == "__main__":
    unittest.main()
