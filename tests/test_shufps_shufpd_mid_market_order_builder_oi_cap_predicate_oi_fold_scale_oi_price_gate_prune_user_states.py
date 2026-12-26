import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['mid_market_order_builder_115', 'oi_cap_predicate_115', 'oi_fold_scale_115', 'oi_price_gate_115', 'prune_user_states_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class ShufTest(unittest.TestCase):
    def test_shuffles(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "0fc6ca1b")  # shufps xmm1, xmm2, 0x1b
                self.assertEqual(row.op, "shufps")
                mach = m.Machine(None)
                mach.xmm[1] = 0x44444444_33333333_22222222_11111111
                mach.xmm[2] = 0x88888888_77777777_66666666_55555555
                mach.step(row)
                self.assertEqual(mach.xmm[1], 0x55555555_66666666_33333333_44444444)
                row = dec(m, "660fc6ca01")  # shufpd xmm1, xmm2, 1
                self.assertEqual(row.op, "shufpd")
                mach = m.Machine(None)
                mach.xmm[1] = 0x22222222_22222222_11111111_11111111
                mach.xmm[2] = 0x44444444_44444444_33333333_33333333
                mach.step(row)
                self.assertEqual(mach.xmm[1], 0x33333333_33333333_22222222_22222222)
if __name__ == "__main__":
    unittest.main()
