import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import ledger_maps_115 as maps
import ledger_push_115 as push

class PshuflwDestHigh(unittest.TestCase):
    def check(self, mod):
        ins = mod.decode_one(bytes.fromhex("f20f70ca1b"), 0, 0x1000)  # pshuflw xmm1, xmm2, 0x1b
        self.assertEqual(ins.op, "pshuflw")
        mach = mod.Machine.__new__(mod.Machine)
        mach.xmm = [[0, 0] for _ in range(16)]
        mach.xmm[1] = [0x0003000200010000, 0xAAAAAAAAAAAAAAAA]
        mach.xmm[2] = [0x4444333322221111, 0xBBBBBBBBBBBBBBBB]
        mach.do_sse(ins)
        # low words shuffled 3,2,1,0; high qword is destination's, unchanged
        self.assertEqual(mach.xmm[1], [0x1111222233334444, 0xAAAAAAAAAAAAAAAA])
    def test_ledger_maps(self): self.check(maps)
    def test_ledger_push(self): self.check(push)
if __name__ == "__main__":
    unittest.main()
