import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['bridge_eth_event_wire_115', 'gas_auction_price', 'mid_market_order_builder_115', 'oi_fold_scale_115', 'prune_user_states_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):

    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                for h,op,before,after in [("f8","clc",True,False),("f9","stc",False,True),("f5","cmc",False,True),("f5","cmc",True,False)]:
                    row=dec(m,h); self.assertEqual(row.op,op)
                    mach=m.Machine(None); mach.cf=before; mach.step(row); self.assertEqual(mach.cf,after)

if __name__ == "__main__":
    unittest.main()
