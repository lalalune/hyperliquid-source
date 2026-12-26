import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['book_peer_links_115', 'const_name_flow_115', 'mid_market_order_builder_115', 'oi_fold_scale_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):
    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "6aff")
                self.assertEqual(row.op, "pushi")
                mach = m.Machine(None)
                mach.regs[4] = 0x7FEFFFF00
                mach.step(row)
                self.assertEqual(mach.regs[4], 0x7FEFFFF00-8)
                self.assertEqual(mach.memory.read(0x7FEFFFF00-8, 8), (1<<64)-1)
                row = dec(m, "fff0")
                self.assertEqual(row.op, "pushm")
                mach.regs[0] = 0x1234
                mach.step(row)
                self.assertEqual(mach.memory.read(0x7FEFFFF00-16, 8), 0x1234)
if __name__ == "__main__":
    unittest.main()
