
import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['oi_price_gate_115', 'oi_cap_predicate_115', 'oi_fold_scale_115', 'mid_market_order_builder_115', 'const_name_flow_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):
    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                cases=[("660f72f002","pslld"),("660f72e002","psrad"),("660f73f003","psllq"),("660f73d801","psrldq"),("660f73f801","pslldq")]
                for h,op in cases: self.assertEqual(dec(m,h).op,op)
                base=0x40000000ffffffff0000000280000001
                mach=m.Machine(None); mach.xmm[0]=base; mach.step(dec(m,"660f72f002"))
                self.assertEqual(mach.xmm[0],0xfffffffc0000000800000004)
                mach=m.Machine(None); mach.xmm[0]=base; mach.step(dec(m,"660f72e002"))
                self.assertEqual(mach.xmm[0],0x10000000ffffffff00000000e0000000)
                mach=m.Machine(None); mach.xmm[0]=base; mach.step(dec(m,"660f73f003"))
                self.assertEqual(mach.xmm[0],((base&((1<<64)-1))<<3&((1<<64)-1))|(((base>>64)<<3&((1<<64)-1))<<64))
                mach=m.Machine(None); mach.xmm[0]=base; mach.step(dec(m,"660f73d801"))
                self.assertEqual(mach.xmm[0],base>>8)
                mach=m.Machine(None); mach.xmm[0]=base; mach.step(dec(m,"660f73f801"))
                self.assertEqual(mach.xmm[0],(base<<8)&((1<<128)-1))
if __name__ == "__main__":
    unittest.main()
