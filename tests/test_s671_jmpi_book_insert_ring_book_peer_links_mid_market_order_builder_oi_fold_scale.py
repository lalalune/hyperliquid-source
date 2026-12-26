import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['book_insert_ring_115', 'book_peer_links_115', 'mid_market_order_builder_115', 'oi_fold_scale_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):
    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "ffe0")
                self.assertEqual(row.op, "jmpi")
                mach = m.Machine(None)
                mach.regs[0] = 0x401000
                self.assertEqual(mach.step(row), 0x401000)
if __name__ == "__main__":
    unittest.main()
