import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['gas_auction_price', 'risk_position_family115', 'risk_position_ratio115', 'vault_amount_helper115', 'vault_base_conversion115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class ShufpsTest(unittest.TestCase):
    def test_shufps(self):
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
                row = dec(m, "0fc6cae4")  # identity selectors
                mach = m.Machine(None)
                mach.xmm[1] = 0x44444444_33333333_22222222_11111111
                mach.xmm[2] = 0x88888888_77777777_66666666_55555555
                mach.step(row)
                self.assertEqual(mach.xmm[1], 0x88888888_77777777_22222222_11111111)
if __name__ == "__main__":
    unittest.main()
