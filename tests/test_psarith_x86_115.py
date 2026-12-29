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


import struct


def singles(*values):
    return sum(struct.unpack("<I", struct.pack("<f", value))[0] << (32 * index)
               for index, value in enumerate(values))


class PsArithTests(unittest.TestCase):
    def test_subps_mulps_divps_lanes(self):
        # 0f 5c c1: subps xmm0, xmm1
        got = run([0x0F, 0x5C, 0xC1], singles(5.0, 1.5, -2.0, 0.0),
                  singles(2.0, 0.5, 2.0, 1.0)).xmm[0]
        self.assertEqual(got, singles(3.0, 1.0, -4.0, -1.0))
        # 0f 59 c1: mulps xmm0, xmm1
        got = run([0x0F, 0x59, 0xC1], singles(2.0, -3.0, 0.5, 4.0),
                  singles(4.0, 2.0, 8.0, 0.25)).xmm[0]
        self.assertEqual(got, singles(8.0, -6.0, 4.0, 1.0))
        # 0f 5e c1: divps xmm0, xmm1
        got = run([0x0F, 0x5E, 0xC1], singles(8.0, 1.0, -9.0, 5.0),
                  singles(2.0, 4.0, 3.0, 0.5)).xmm[0]
        self.assertEqual(got, singles(4.0, 0.25, -3.0, 10.0))

    def test_divps_by_zero_and_nan(self):
        # 1/0 = +inf, -1/0 = -inf, 0/0 = indefinite QNaN, SNaN quieted
        got = run([0x0F, 0x5E, 0xC1],
                  singles(1.0, -1.0, 0.0, 1.0),
                  singles(0.0, 0.0, 0.0, 2.0)).xmm[0]
        lanes = [(got >> (32 * i)) & 0xFFFFFFFF for i in range(4)]
        self.assertEqual(lanes, [0x7F800000, 0xFF800000, 0xFFC00000,
                                 struct.unpack("<I", struct.pack("<f", 0.5))[0]])
        # an SNaN operand is quieted, payload kept
        got = run([0x0F, 0x5C, 0xC1], 0x7F800001, singles(1.0, 0, 0, 0)).xmm[0]
        self.assertEqual(got & 0xFFFFFFFF, 0x7FC00001)


if __name__ == "__main__":
    unittest.main()
