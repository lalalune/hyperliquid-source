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


def run(raw, xmm0=0, xmm1=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def pack(*values):
    return sum(f32(value) << (32 * index) for index, value in enumerate(values))



class MinMaxPsTests(unittest.TestCase):
    def test_minps_lanes_and_signed_zero_tie(self):
        # 0f 5d c1: minps xmm0, xmm1
        got = run([0x0F, 0x5D, 0xC1], pack(1.0, 4.0, -2.0, 0.0),
                  pack(2.0, 3.0, -5.0, -0.0)).xmm[0]
        self.assertEqual(got, pack(1.0, 3.0, -5.0, -0.0))

    def test_maxps_lanes_and_signed_zero_tie(self):
        # 0f 5f c1: maxps xmm0, xmm1
        got = run([0x0F, 0x5F, 0xC1], pack(1.0, 4.0, -2.0, -0.0),
                  pack(2.0, 3.0, -5.0, 0.0)).xmm[0]
        self.assertEqual(got, pack(2.0, 4.0, -2.0, 0.0))

    def test_nan_takes_second_operand(self):
        nan = 0x7FC00001
        got = run([0x0F, 0x5D, 0xC1], nan, pack(7.0, 0.0, 0.0, 0.0)).xmm[0]
        self.assertEqual(got & 0xFFFFFFFF, f32(7.0))
        got = run([0x0F, 0x5F, 0xC1], pack(7.0, 0.0, 0.0, 0.0), nan).xmm[0]
        self.assertEqual(got & 0xFFFFFFFF, nan)


    def test_signed_zero_tie_takes_second_operand(self):
        # Equal values return SRC2, so (-0, +0) -> +0 and
        # (+0, -0) -> -0 for both MINPS and MAXPS.
        for raw in ([0x0F, 0x5D, 0xC1], [0x0F, 0x5F, 0xC1]):
            got = run(raw, pack(-0.0, 0.0, 0.0, 0.0),
                      pack(0.0, 0.0, 0.0, 0.0)).xmm[0]
            self.assertEqual(got & 0xFFFFFFFF, f32(0.0))
            got = run(raw, pack(0.0, 0.0, 0.0, 0.0),
                      pack(-0.0, 0.0, 0.0, 0.0)).xmm[0]
            self.assertEqual(got & 0xFFFFFFFF, f32(-0.0))


if __name__ == "__main__":
    unittest.main()
