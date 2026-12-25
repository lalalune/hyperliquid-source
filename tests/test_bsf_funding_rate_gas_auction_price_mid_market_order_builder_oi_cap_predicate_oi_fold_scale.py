import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['funding_rate115', 'gas_auction_price', 'mid_market_order_builder_115', 'oi_cap_predicate_115', 'oi_fold_scale_115']
def dec(m, code):
    return m.decode(lambda va, n: code[va-0x1000:va-0x1000+n], 0x1000)
class BsfTest(unittest.TestCase):
    def test_decode_and_execute(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, bytes.fromhex("480fbccb"))  # bsf rcx, rbx
                self.assertEqual((row.op, row.a, row.b, row.width), ("bsf", ("r", 1), ("r", 3), 8))
                mach = m.Machine(None); mach.regs[3] = 0b101000; mach.regs[1] = 99
                mach.step(row)
                self.assertEqual(mach.regs[1], 3)
                self.assertFalse(mach.zf)
                mach = m.Machine(None); mach.regs[3] = 0; mach.regs[1] = 99
                mach.step(row)
                self.assertEqual(mach.regs[1], 99)
                self.assertTrue(mach.zf)
if __name__ == "__main__":
    unittest.main()
