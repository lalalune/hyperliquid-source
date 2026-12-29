import pathlib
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



class PclmulqdqTests(unittest.TestCase):
    def test_low_by_low(self):
        # 66 0f 3a 44 c1 00: pclmulqdq xmm0, xmm1, 0
        got = run([0x66, 0x0F, 0x3A, 0x44, 0xC1, 0x00],
                  0b1011, 0b1101).xmm[0]
        # (x^3+x+1)(x^3+x^2+1) = x^6+x^5+x^4+x^3+x^2+x+1
        self.assertEqual(got, 0b1111111)

    def test_high_by_high(self):
        # imm8 0x11 selects both high qwords
        got = run([0x66, 0x0F, 0x3A, 0x44, 0xC1, 0x11],
                  (3 << 64) | 0xFF, (5 << 64) | 0xFF).xmm[0]
        self.assertEqual(got, 0b1111)  # (x+1)(x^2+1) = x^3+x^2+x+1

    def test_full_width(self):
        got = run([0x66, 0x0F, 0x3A, 0x44, 0xC1, 0x00],
                  (1 << 64) - 1, 2).xmm[0]
        self.assertEqual(got, ((1 << 64) - 1) << 1)


if __name__ == "__main__":
    unittest.main()
