import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['bole_rate115', 'book_insert_ring_115', 'book_peer_links_115', 'bridge_eth_event_wire_115', 'funding_rate115']
def dec(m, code):
    return m.decode(lambda va, n: code[va-0x1000:va-0x1000+n], 0x1000)
class SahfLahfTest(unittest.TestCase):
    def test_decode_and_execute(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                self.assertEqual(dec(m, bytes.fromhex("9e")).op, "sahf")
                row = dec(m, bytes.fromhex("9f"))
                self.assertEqual(row.op, "lahf")
                mach = m.Machine(None); mach.regs[0] = 0x1234
                mach.sf = mach.zf = mach.pf = mach.cf = True
                mach.step(row)
                self.assertEqual(mach.regs[0], 0xC734)
                mach = m.Machine(None); mach.regs[0] = 0x8034; mach.of = True
                mach.step(dec(m, bytes.fromhex("9e")))
                self.assertTrue(mach.sf); self.assertFalse(mach.zf or mach.pf or mach.cf)
                self.assertTrue(mach.of)
if __name__ == "__main__":
    unittest.main()
