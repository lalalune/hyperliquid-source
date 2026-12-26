import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['vault_withdraw_gate_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):

    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                cases=[("660f63c1","packsswb"),("660f6bc1","packssdw"),("660f67c1","packuswb"),("660f75c1","pcmpeqw"),("660f64c1","pcmpgtb"),("660f65c1","pcmpgtw"),("660f66c1","pcmpgtd"),("660f68c1","punpckhbw"),("660f69c1","punpckhwd"),("660f6ac1","punpckhdq"),("660f6dc1","punpckhqdq"),("660f61c1","punpcklwd"),("0fc6c11b","shufps")]
                for h,op in cases: self.assertEqual(dec(m,h).op,op)
                mach=m.Machine(None); mach.xmm[0]=0x00010002000300040005000600070008; mach.xmm[1]=0x01010101010101010101010101010101
                mach.step(dec(m,"660f75c1")); self.assertEqual(mach.xmm[0],0)
                mach=m.Machine(None); mach.xmm[0]=1; mach.xmm[1]=2<<64
                mach.step(dec(m,"0fc6c120")); self.assertEqual(mach.xmm[0],1|(1<<32)|(2<<64))

if __name__ == "__main__":
    unittest.main()
