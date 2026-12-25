import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['twap_slice_115', 'bridge_eth_event_wire_115', 'risk_position_family115', 'risk_position_ratio115', 'vault_amount_helper115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):
    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "660f72d202")
                self.assertEqual(row.op, "psrld")
                mach = m.Machine(None)
                mach.xmm[2] = 0x80000004_40000008_20000010_10000020
                mach.step(row)
                self.assertEqual(mach.xmm[2], 0x20000001_10000002_08000004_04000008)
                row = dec(m, "660f73d204")
                self.assertEqual(row.op, "psrlq")
                mach.xmm[2] = 0x8000000000000040_4000000000000080
                mach.step(row)
                self.assertEqual(mach.xmm[2], 0x0800000000000004_0400000000000008)
if __name__ == "__main__":
    unittest.main()
