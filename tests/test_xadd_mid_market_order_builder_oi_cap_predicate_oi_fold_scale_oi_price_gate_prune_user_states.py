import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['mid_market_order_builder_115', 'oi_cap_predicate_115', 'oi_fold_scale_115', 'oi_price_gate_115', 'prune_user_states_115']
def dec(m, code):
    return m.decode(lambda va, n: code[va-0x1000:va-0x1000+n], 0x1000)
class XaddTest(unittest.TestCase):
    def test_decode_and_execute(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, bytes.fromhex("480fc1cb"))  # xadd rbx, rcx
                self.assertEqual((row.op, row.a, row.b, row.width), ("xadd", ("r", 3), ("r", 1), 8))
                mach = m.Machine(None); mach.regs[3] = 40; mach.regs[1] = 2
                mach.step(row)
                self.assertEqual((mach.regs[3], mach.regs[1]), (42, 40))
                self.assertFalse(mach.zf)
                row8 = dec(m, bytes.fromhex("0fc0cb"))  # xadd bl, cl
                self.assertEqual(row8.width, 1)
                mach = m.Machine(None); mach.regs[3] = 0x100; mach.regs[1] = 0
                mach.step(row8)
                self.assertEqual(mach.regs[3], 0x100)
                self.assertTrue(mach.zf)
if __name__ == "__main__":
    unittest.main()
