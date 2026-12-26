import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['book_insert_ring_115', 'book_peer_links_115', 'const_name_flow_115', 'mid_market_order_builder_115', 'oi_fold_scale_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class PshufTest(unittest.TestCase):
    def test_shuffles(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                src = 0x44444444_33333333_22222222_11111111
                row = dec(m, "660f70ca1b")  # pshufd xmm1, xmm2, 0x1b (reverse)
                self.assertEqual(row.op, "pshufd")
                mach = m.Machine(None); mach.xmm[2] = src; mach.step(row)
                self.assertEqual(mach.xmm[1], 0x11111111_22222222_33333333_44444444)
                row = dec(m, "660f70ca00")  # broadcast low dword
                mach = m.Machine(None); mach.xmm[2] = src; mach.step(row)
                self.assertEqual(mach.xmm[1], 0x11111111_11111111_11111111_11111111)
                row = dec(m, "f20f70ca1b")  # pshuflw xmm1, xmm2, 0x1b
                self.assertEqual(row.op, "pshuflw")
                mach = m.Machine(None)
                mach.xmm[2] = 0x88888888_77777777_44443333_22221111
                mach.step(row)
                self.assertEqual(mach.xmm[1], 0x88888888_77777777_11112222_33334444)
if __name__ == "__main__":
    unittest.main()
