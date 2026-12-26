import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['book_insert_ring_115', 'book_peer_links_115', 'risk_position_family115', 'risk_position_ratio115', 'vault_amount_helper115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):
    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "48c1d001")
                self.assertEqual(row.op, "rcl")
                mach = m.Machine(None)
                mach.regs[0] = 0x8000000000000000
                mach.cf = False
                mach.step(row)
                self.assertEqual(mach.regs[0], 0)
                self.assertTrue(mach.cf)
                row = dec(m, "48c1d801")
                self.assertEqual(row.op, "rcr")
                mach.regs[0] = 1
                mach.cf = True
                mach.step(row)
                self.assertEqual(mach.regs[0], 0x8000000000000000)
                self.assertTrue(mach.cf)
                row = dec(m, "48c1c001")
                self.assertEqual(row.op, "rol")
                mach.regs[0] = 0x8000000000000001
                mach.step(row)
                self.assertEqual(mach.regs[0], 3)
if __name__ == "__main__":
    unittest.main()
