import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['book_peer_links_115', 'const_name_flow_115', 'mid_market_order_builder_115', 'oi_fold_scale_115']
def dec(m, code):
    return m.decode(lambda va, n: code[va-0x1000:va-0x1000+n], 0x1000)
class LzcntBsrTest(unittest.TestCase):
    def test_decode_and_execute(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, bytes.fromhex("f3480fbdcb"))  # lzcnt rcx, rbx
                self.assertEqual((row.op, row.a, row.b, row.width), ("lzcnt", ("r", 1), ("r", 3), 8))
                mach = m.Machine(None); mach.regs[3] = 1 << 60
                mach.step(row)
                self.assertEqual(mach.regs[1], 3); self.assertFalse(mach.cf)
                mach = m.Machine(None); mach.regs[3] = 0
                mach.step(row)
                self.assertEqual(mach.regs[1], 64); self.assertTrue(mach.cf); self.assertFalse(mach.zf)
                row = dec(m, bytes.fromhex("480fbdcb"))  # bsr rcx, rbx
                self.assertEqual(row.op, "bsr")
                mach = m.Machine(None); mach.regs[3] = 0b101000; mach.regs[1] = 99
                mach.step(row)
                self.assertEqual(mach.regs[1], 5); self.assertFalse(mach.zf)
                mach = m.Machine(None); mach.regs[3] = 0; mach.regs[1] = 99
                mach.step(row)
                self.assertEqual(mach.regs[1], 99); self.assertTrue(mach.zf)
if __name__ == "__main__":
    unittest.main()
