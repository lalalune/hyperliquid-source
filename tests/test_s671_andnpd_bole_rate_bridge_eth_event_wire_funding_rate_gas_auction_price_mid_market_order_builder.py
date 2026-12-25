import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['bole_rate115', 'bridge_eth_event_wire_115', 'funding_rate115', 'gas_auction_price', 'mid_market_order_builder_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):
    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "660f55ca")
                self.assertEqual(row.op, "andnpd")
                mach = m.Machine(None)
                mach.xmm[1] = 0xFF00FF00FF00FF00_FF00FF00FF00FF00
                mach.xmm[2] = 0xFFFF0000FFFF0000_FFFF0000FFFF0000
                mach.step(row)
                self.assertEqual(mach.xmm[1], 0x00FF000000FF0000_00FF000000FF0000)
if __name__ == "__main__":
    unittest.main()
