import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['bole_rate115', 'book_insert_ring_115', 'book_peer_links_115', 'bridge_eth_event_wire_115', 'const_name_flow_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class UnpcklpdTest(unittest.TestCase):
    def test_unpcklpd(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "660f14ca")  # unpcklpd xmm1, xmm2
                self.assertEqual(row.op, "unpcklpd")
                mach = m.Machine(None)
                mach.xmm[1] = 0x2222222222222222_1111111111111111
                mach.xmm[2] = 0x4444444444444444_3333333333333333
                mach.step(row)
                self.assertEqual(mach.xmm[1], 0x3333333333333333_1111111111111111)
if __name__ == "__main__":
    unittest.main()
