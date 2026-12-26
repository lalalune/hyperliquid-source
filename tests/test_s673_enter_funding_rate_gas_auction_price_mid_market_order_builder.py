import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['funding_rate115', 'gas_auction_price', 'mid_market_order_builder_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):

    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                row=dec(m,"c8100000"); self.assertEqual(row.op,"enter")
                mach=m.Machine(None); mach.regs[m.RSP]=m.HEAP_BASE+0x1000; mach.regs[m.RBP]=0x1234; mach.step(row)
                self.assertEqual(mach.regs[m.RBP],m.HEAP_BASE+0x1000-8)
                self.assertEqual(mach.regs[m.RSP],m.HEAP_BASE+0x1000-8-0x10)
                row=dec(m,"c9"); self.assertEqual(row.op,"leave"); mach.step(row)
                self.assertEqual(mach.regs[m.RBP],0x1234)
                self.assertEqual(mach.regs[m.RSP],m.HEAP_BASE+0x1000)

if __name__ == "__main__":
    unittest.main()
