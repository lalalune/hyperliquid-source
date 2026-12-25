import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['funding_rate115', 'gas_auction_price', 'mid_market_order_builder_115', 'oi_cap_predicate_115', 'oi_fold_scale_115']
def dec(m, code):
    return m.decode(lambda va, n: code[va-0x1000:va-0x1000+n], 0x1000)
class PushfPopfTest(unittest.TestCase):
    def test_decode_and_execute(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, bytes.fromhex("9c"))
                self.assertEqual((row.op, row.width), ("pushf", 8))
                self.assertEqual((dec(m, bytes.fromhex("669c")).op, dec(m, bytes.fromhex("669c")).width), ("pushf", 2))
                self.assertEqual(dec(m, bytes.fromhex("9d")).op, "popf")
                mach = m.Machine(None); mach.regs[4] = m.STACK_TOP
                mach.cf = mach.pf = mach.zf = mach.sf = mach.of = True
                mach.step(row)
                self.assertEqual(mach.regs[4], m.STACK_TOP - 8)
                self.assertEqual(mach.memory.read(mach.regs[4], 8), 0x8C7 | 1 << 9)
                mach.cf = mach.pf = mach.zf = mach.sf = mach.of = False
                mach.step(dec(m, bytes.fromhex("9d")))
                self.assertEqual(mach.regs[4], m.STACK_TOP)
                self.assertTrue(mach.cf and mach.pf and mach.zf and mach.sf and mach.of)
                mach.regs[4] = m.STACK_TOP - 8
                mach.memory.write(mach.regs[4], 8, 0x100)
                with self.assertRaises(m.Halt):
                    mach.step(dec(m, bytes.fromhex("9d")))
if __name__ == "__main__":
    unittest.main()
