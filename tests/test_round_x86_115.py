import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
def d64(v): return struct.unpack("<Q", struct.pack("<d", v))[0]
def f32(v): return struct.unpack("<I", struct.pack("<f", v))[0]

class RoundTests(unittest.TestCase):
    """ROUNDPS/PD/SS/SD (66 0F3A 08/09/0A/0B) were undecodable in the shared tool."""
    def run_round(self, opcode, dest, src, imm):
        m = x86_115.Machine(None)
        m.xmm[1], m.xmm[2] = dest, src
        m.step(decode(bytes([0x66, 0x0F, 0x3A, opcode, 0xCA, imm])))  # round xmm1, xmm2, imm
        return m.xmm[1]
    def test_roundpd_modes(self):
        src = d64(2.5) | d64(-2.5) << 64
        # imm[1:0]: 0 nearest-even, 1 floor, 2 ceil, 3 truncate.
        self.assertEqual(self.run_round(0x09, 0, src, 0), d64(2.0) | d64(-2.0) << 64)
        self.assertEqual(self.run_round(0x09, 0, src, 1), d64(2.0) | d64(-3.0) << 64)
        self.assertEqual(self.run_round(0x09, 0, src, 2), d64(3.0) | d64(-2.0) << 64)
        self.assertEqual(self.run_round(0x09, 0, src, 3), d64(2.0) | d64(-2.0) << 64)
        # imm[2] selects MXCSR.RC; unmodeled here, so the architectural
        # default (nearest-even) applies and imm[1:0] is ignored.
        self.assertEqual(self.run_round(0x09, 0, src, 0x07), d64(2.0) | d64(-2.0) << 64)
    def test_roundps_lanes_and_signed_zero(self):
        src = f32(0.5) | f32(-0.5) << 32 | f32(3.5) << 64 | f32(-3.5) << 96
        self.assertEqual(self.run_round(0x08, 0, src, 0),
                         f32(0.0) | f32(-0.0) << 32 | f32(4.0) << 64 | f32(-4.0) << 96)
        self.assertEqual(self.run_round(0x08, 0, src, 2),
                         f32(1.0) | f32(-0.0) << 32 | f32(4.0) << 64 | f32(-3.0) << 96)
    def test_roundsd_scalar_preserves_high(self):
        dest = d64(9.0) | d64(7.0) << 64
        got = self.run_round(0x0B, dest, d64(-1.5), 1)  # floor
        self.assertEqual(got, d64(-2.0) | d64(7.0) << 64)
    def test_roundss_scalar_preserves_upper(self):
        dest = f32(9.0) | f32(7.0) << 32 | f32(5.0) << 64 | f32(3.0) << 96
        got = self.run_round(0x0A, dest, f32(1.5), 0)  # nearest-even
        self.assertEqual(got, f32(2.0) | f32(7.0) << 32 | f32(5.0) << 64 | f32(3.0) << 96)
    def test_no_66_refused(self):
        with self.assertRaises(x86_115.EvidenceError):
            decode(bytes([0x0F, 0x3A, 0x09, 0xCA, 0x00]))
if __name__ == "__main__": unittest.main()
