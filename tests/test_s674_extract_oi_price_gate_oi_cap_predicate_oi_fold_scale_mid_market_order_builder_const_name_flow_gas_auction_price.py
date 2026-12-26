
import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['oi_price_gate_115', 'oi_cap_predicate_115', 'oi_fold_scale_115', 'mid_market_order_builder_115', 'const_name_flow_115', 'gas_auction_price']
PSHUFHW = True
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):
    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                cases=[("0f50c1","movmskps"),("660fc5c102","pextrw")]
                if PSHUFHW: cases.append(("f30f70c11b","pshufhw"))
                for h,op in cases: self.assertEqual(dec(m,h).op,op)
                base=0x40000000ffffffff0000000280000001
                mach=m.Machine(None); mach.xmm[1]=base; mach.step(dec(m,"0f50c1"))
                self.assertEqual(mach.regs[0],0b0101)
                mach=m.Machine(None); mach.xmm[1]=base; mach.step(dec(m,"660fc5c102"))
                self.assertEqual(mach.regs[0],0x0002)
                if PSHUFHW:
                    mach=m.Machine(None); mach.xmm[1]=0x00070006000500040003000200010000; mach.step(dec(m,"f30f70c11b"))
                    self.assertEqual(mach.xmm[0],0x00040005000600070003000200010000)
if __name__ == "__main__":
    unittest.main()
