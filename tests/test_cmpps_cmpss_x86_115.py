import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def decode(data): return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)
def run_op(data, left, right):
    m=x86_115.Machine(None); m.xmm[0]=left; m.xmm[1]=right; m.step(decode(data)); return m.xmm[0]
def singles(*vals):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32*i) for i,v in enumerate(vals))
ALL=0xFFFFFFFF
class CmpPsSsTests(unittest.TestCase):
    """CMPPS (0F C2) and CMPSS (F3 0F C2) were undecodable; only the
    66 CMPPD and F2 CMPEQSD forms decode in the shared interpreter."""
    def test_cmpps_predicates(self):
        left=singles(1.0,2.0,3.0,float("nan")); right=singles(1.0,3.0,2.0,1.0)
        # eq, lt, le, unord
        self.assertEqual(run_op(bytes([0x0F,0xC2,0xC1,0]),left,right), ALL)
        self.assertEqual(run_op(bytes([0x0F,0xC2,0xC1,1]),left,right), ALL<<32)
        self.assertEqual(run_op(bytes([0x0F,0xC2,0xC1,2]),left,right), ALL|ALL<<32)
        self.assertEqual(run_op(bytes([0x0F,0xC2,0xC1,3]),left,right), ALL<<96)
    def test_cmpps_negated_predicates(self):
        left=singles(1.0,2.0,3.0,float("nan")); right=singles(1.0,3.0,2.0,1.0)
        self.assertEqual(run_op(bytes([0x0F,0xC2,0xC1,4]),left,right), ALL<<32|ALL<<64|ALL<<96)
        self.assertEqual(run_op(bytes([0x0F,0xC2,0xC1,5]),left,right), ALL|ALL<<64|ALL<<96)
        self.assertEqual(run_op(bytes([0x0F,0xC2,0xC1,6]),left,right), ALL<<64|ALL<<96)
        self.assertEqual(run_op(bytes([0x0F,0xC2,0xC1,7]),left,right), ALL|ALL<<32|ALL<<64)
    def test_cmpss_preserves_upper(self):
        left=(0xDEADBEEF<<96)|singles(2.0); right=singles(3.0)
        self.assertEqual(run_op(bytes([0xF3,0x0F,0xC2,0xC1,1]),left,right),(0xDEADBEEF<<96)|ALL)
        self.assertEqual(run_op(bytes([0xF3,0x0F,0xC2,0xC1,0]),left,right),0xDEADBEEF<<96)
if __name__=="__main__": unittest.main()
