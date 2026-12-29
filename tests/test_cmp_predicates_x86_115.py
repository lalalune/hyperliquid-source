import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115
def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)
def bits(v): return struct.unpack("<Q", struct.pack("<d", v))[0]

class CmpPredicateTests(unittest.TestCase):
    # Host-CPU verified: a=(9.0, x), b=(8.0, y); high lane 9 vs 8.
    CASES = [(1.0,2.0),(2.0,1.0),(1.0,1.0),(float("nan"),1.0),(1.0,float("nan"))]
    EXPECT = {  # low-lane truth per predicate 0..7 (EQ LT LE UNORD NEQ NLT NLE ORD)
        0:[0,0,1,0,0],1:[1,0,0,0,0],2:[1,0,1,0,0],3:[0,0,0,1,1],
        4:[1,1,0,1,1],5:[0,1,1,1,1],6:[0,1,0,1,1],7:[1,1,1,0,0]}
    def machine(self, x, y):
        m = x86_115.Machine(None)
        m.xmm[0] = bits(x) | bits(9.0) << 64
        m.xmm[1] = bits(y) | bits(8.0) << 64
        return m
    def test_cmppd_all_predicates(self):
        for pred, row in self.EXPECT.items():
            for (x, y), want in zip(self.CASES, row):
                m = self.machine(x, y)
                m.step(dec([0x66,0x0F,0xC2,0xC1,pred]))
                self.assertEqual(m.xmm[0] & x86_115.MASK[8], x86_115.MASK[8] if want else 0, (pred,x,y))
                # high lane 9 vs 8
                self.assertEqual(m.xmm[0] >> 64, x86_115.MASK[8] if pred in (4,5,6,7) else 0, pred)
    def test_cmpsd_all_predicates_preserves_high(self):
        for pred, row in self.EXPECT.items():
            for (x, y), want in zip(self.CASES, row):
                m = self.machine(x, y)
                m.step(dec([0xF2,0x0F,0xC2,0xC1,pred]))
                self.assertEqual(m.xmm[0] & x86_115.MASK[8], x86_115.MASK[8] if want else 0, (pred,x,y))
                self.assertEqual(m.xmm[0] >> 64, bits(9.0))
    def test_predicate_imm_masked_to_3_bits(self):
        m = self.machine(1.0, 2.0)  # imm 0xF9 = LT, host-verified
        m.step(dec([0x66,0x0F,0xC2,0xC1,0xF9]))
        self.assertEqual(m.xmm[0] & x86_115.MASK[8], x86_115.MASK[8])
        m = self.machine(1.0, 2.0)
        m.step(dec([0xF2,0x0F,0xC2,0xC1,0xF9]))
        self.assertEqual(m.xmm[0] & x86_115.MASK[8], x86_115.MASK[8])
if __name__ == "__main__": unittest.main()
