import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

def decode(data):
    return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)

def run_op(data, left, right):
    machine = x86_115.Machine(None)
    machine.xmm[0] = left
    machine.xmm[1] = right
    machine.step(decode(data))
    return machine.xmm[0]


def doubles(a, b):
    return struct.unpack("<Q", struct.pack("<d", a))[0] | struct.unpack("<Q", struct.pack("<d", b))[0] << 64

class CvtE6Tests(unittest.TestCase):
    """0F E6 conversions were undecodable: F3 CVTDQ2PD, F2 CVTPD2DQ,
    66 CVTTPD2DQ, although the 0F 5B packed conversions are modelled
    in sibling tools and scalar CVT forms decode here."""

    def test_cvtdq2pd(self):
        source = (-3 & 0xFFFFFFFF) | 7 << 32
        self.assertEqual(run_op(bytes([0xF3, 0x0F, 0xE6, 0xC1]), 0, source), doubles(-3.0, 7.0))

    def test_cvtpd2dq_rounds_nearest_even_and_zeroes_high(self):
        result = run_op(bytes([0xF2, 0x0F, 0xE6, 0xC1]), (1 << 128) - 1, doubles(2.5, 3.5))
        self.assertEqual(result, 2 | 4 << 32)

    def test_cvttpd2dq_truncates(self):
        result = run_op(bytes([0x66, 0x0F, 0xE6, 0xC1]), 0, doubles(-2.9, 2.9))
        self.assertEqual(result, (-2 & 0xFFFFFFFF) | 2 << 32)

    def test_overflow_and_nan_give_indefinite(self):
        for prefix in (0xF2, 0x66):
            result = run_op(bytes([prefix, 0x0F, 0xE6, 0xC1]), 0, doubles(float("nan"), 3e9))
            self.assertEqual(result, 0x80000000 | 0x80000000 << 32)

if __name__ == "__main__":
    unittest.main()
