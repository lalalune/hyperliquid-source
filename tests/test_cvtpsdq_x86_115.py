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


def run(raw, xmm1=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    machine.xmm[1] = xmm1
    machine.step(x86_115.decode(window(raw), 0))
    return machine.xmm[0]


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]



class CvtPsDqTests(unittest.TestCase):
    def test_cvtdq2ps(self):
        # 0f 5b c1: cvtdq2ps xmm0, xmm1
        src = 1 | (0xFFFFFFFE << 32) | (16777217 << 64) | (0x80000000 << 96)
        want = f32(1.0) | f32(-2.0) << 32 | f32(16777216.0) << 64 | f32(-2147483648.0) << 96
        self.assertEqual(run([0x0F, 0x5B, 0xC1], src), want)

    def test_cvtps2dq_rounds_nearest_even(self):
        # 66 0f 5b c1: cvtps2dq xmm0, xmm1 (MXCSR power-on rounding)
        src = f32(1.5) | f32(2.5) << 32 | f32(-1.5) << 64 | f32(-2.5) << 96
        want = 2 | 2 << 32 | 0xFFFFFFFE << 64 | 0xFFFFFFFE << 96
        self.assertEqual(run([0x66, 0x0F, 0x5B, 0xC1], src), want)

    def test_cvttps2dq_truncates(self):
        # f3 0f 5b c1: cvttps2dq xmm0, xmm1
        src = f32(1.9) | f32(-1.9) << 32 | f32(0.5) << 64 | f32(-0.5) << 96
        want = 1 | 0xFFFFFFFF << 32
        self.assertEqual(run([0xF3, 0x0F, 0x5B, 0xC1], src), want)

    def test_f2_0f_5b_stays_undecodable(self):
        # f2 0f 5b c1 has no valid encoding (#UD); only plain/66/f3 exist.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0xF2, 0x0F, 0x5B, 0xC1]), 0)

    def test_indefinite_for_nan_and_overflow(self):
        src = 0x7FC00000 | f32(3.0e9) << 32 | f32(float("inf")) << 64 | f32(-2147483648.0) << 96
        want = 0x80000000 | 0x80000000 << 32 | 0x80000000 << 64 | 0x80000000 << 96
        self.assertEqual(run([0x66, 0x0F, 0x5B, 0xC1], src), want)
        self.assertEqual(run([0xF3, 0x0F, 0x5B, 0xC1], src), want)


if __name__ == "__main__":
    unittest.main()
