import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['book_peer_links_115', 'const_name_flow_115', 'mid_market_order_builder_115', 'oi_cap_predicate_115', 'oi_price_gate_115']
M128 = (1 << 128) - 1
A = 0x0f0f0f0f_33333333_55555555_aaaaaaaa
B = 0xffff0000_12345678_9abcdef0_0f0f0f0f
def dec(m, hexcode):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class PackedLogicalPsTest(unittest.TestCase):
    def test_forms(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                for hexcode, op, want in [
                    ("0f54ca", "andps", A & B),
                    ("0f55ca", "andnps", (~A & B) & M128),
                    ("0f56ca", "orps", A | B),
                    ("0f15ca", "unpckhps",
                     ((A >> 64) & 0xFFFFFFFF) | ((B >> 64) & 0xFFFFFFFF) << 32
                     | ((A >> 96) & 0xFFFFFFFF) << 64 | ((B >> 96) & 0xFFFFFFFF) << 96),
                ]:
                    row = dec(m, hexcode)
                    self.assertEqual(row.op, op)
                    mach = m.Machine(None); mach.xmm[1], mach.xmm[2] = A, B
                    mach.step(row)
                    self.assertEqual(mach.xmm[1], want, op)
                    self.assertEqual(mach.xmm[2], B)
                row = dec(m, "440f55ca")  # andnps xmm9, xmm2
                mach = m.Machine(None); mach.xmm[9], mach.xmm[2] = A, B
                mach.step(row)
                self.assertEqual(mach.xmm[9], (~A & B) & M128)
if __name__ == "__main__":
    unittest.main()
