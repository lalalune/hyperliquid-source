import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['book_insert_ring_115', 'book_peer_links_115', 'const_name_flow_115', 'oi_price_gate_115', 'vault_amount_helper115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):
    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "48f7f9")
                self.assertEqual(row.op, "idiv")
                mach = m.Machine(None)
                mach.regs[0] = (-100) & ((1<<64)-1)
                mach.regs[2] = (1<<64)-1
                mach.regs[1] = 7
                mach.step(row)
                self.assertEqual(mach.regs[0], (-14) & ((1<<64)-1))
                self.assertEqual(mach.regs[2], (-2) & ((1<<64)-1))
if __name__ == "__main__":
    unittest.main()
