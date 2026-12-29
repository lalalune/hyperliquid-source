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



class MandprefixTests(unittest.TestCase):
    def test_last_mandatory_prefix_wins(self):
        cases = (([0xF2, 0x66, 0x0F, 0x10, 0xC1], "movx"),
                 ([0x66, 0xF2, 0x0F, 0x10, 0xC1], "movsd"),
                 ([0xF3, 0x66, 0x0F, 0x10, 0xC1], "movx"),
                 ([0x66, 0xF3, 0x0F, 0x10, 0xC1], "movss"),
                 ([0xF2, 0xF3, 0x0F, 0x10, 0xC1], "movss"),
                 ([0xF3, 0xF2, 0x0F, 0x10, 0xC1], "movsd"),
                 ([0xF3, 0x66, 0x0F, 0x6E, 0xC1], "movd"))
        for raw, op in cases:
            self.assertEqual(x86_115.decode(window(raw), 0).op, op, raw)
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x66, 0xF3, 0x0F, 0x6E, 0xC1]), 0)
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF2, 0x0F, 0x28, 0xC1]), 0)  # no F2 movaps

    def test_step_follows_selected_encoding(self):
        src = (0xBBBB << 64) | 0xAAAA
        m = run([0xF2, 0x66, 0x0F, 0x10, 0xC1], xmm0=0, xmm1=src)  # movupd
        self.assertEqual(m.xmm[0], src)
        m = run([0x66, 0xF2, 0x0F, 0x10, 0xC1], xmm0=0xCCCC << 64, xmm1=src)
        self.assertEqual(m.xmm[0], (0xCCCC << 64) | 0xAAAA)        # movsd low

    def test_gpr_and_string_prefixes_keep_roles(self):
        row = x86_115.decode(window([0x66, 0xF3, 0x89, 0xD8]), 0)  # mov ax, bx
        self.assertEqual((row.op, row.width), ("mov", 2))
        row = x86_115.decode(window([0x66, 0xF3, 0xA5]), 0)        # rep movsw
        self.assertEqual((row.op, row.width, row.target), ("movs", 2, 1))


if __name__ == "__main__":
    unittest.main()
