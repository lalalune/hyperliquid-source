import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
def run_op(data, left, right):
    m=x86_115.Machine(None); m.xmm[0]=left; m.xmm[1]=right; m.step(decode(data)); return m.xmm[0]
def d(a): return struct.unpack("<Q", struct.pack("<d", a))[0]
def f(a): return struct.unpack("<I", struct.pack("<f", a))[0]
class Cvt5aTests(unittest.TestCase):
    """CVTPS2PD (0F 5A), CVTPD2PS (66 0F 5A) and CVTSD2SS (F2 0F 5A)
    were undecodable in the shared interpreter. The F3 CVTSS2SD form
    is left to its own open change."""
    def test_cvtps2pd(self):
        src=f(-1.5)|f(2.25)<<32|(0xFFFFFFFF<<64)
        self.assertEqual(run_op(bytes([0x0F,0x5A,0xC1]),0,src), d(-1.5)|d(2.25)<<64)
    def test_cvtpd2ps_zeroes_high_and_overflows_to_inf(self):
        src=d(1.5)|d(1e300)<<64
        self.assertEqual(run_op(bytes([0x66,0x0F,0x5A,0xC1]),(1<<128)-1,src), f(1.5)|0x7F800000<<32)
    def test_cvtsd2ss_preserves_upper(self):
        left=(0xDEADBEEF<<96)|0x12345678
        self.assertEqual(run_op(bytes([0xF2,0x0F,0x5A,0xC1]),left,d(-0.5)), (0xDEADBEEF<<96)|f(-0.5))
        self.assertEqual(run_op(bytes([0xF2,0x0F,0x5A,0xC1]),left,d(-1e300)), (0xDEADBEEF<<96)|0xFF800000)
if __name__=="__main__": unittest.main()
