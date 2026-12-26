import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['oi_price_gate_115', 'mid_market_order_builder_115', 'oi_cap_predicate_115', 'oi_fold_scale_115', 'const_name_flow_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):

    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                row=dec(m,"660f73d002"); self.assertEqual(row.op,"psrlq")
                mach=m.Machine(None); mach.xmm[0]=(8<<64)|8; mach.step(row)
                self.assertEqual(mach.xmm[0],(2<<64)|2)

if __name__ == "__main__":
    unittest.main()
