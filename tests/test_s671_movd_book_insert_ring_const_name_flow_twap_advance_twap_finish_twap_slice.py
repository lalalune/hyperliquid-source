import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['book_insert_ring_115', 'const_name_flow_115', 'twap_advance_115', 'twap_finish_115', 'twap_slice_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):
    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "660f6ec8")
                self.assertEqual(row.op, "movd")
                mach = m.Machine(None)
                mach.xmm[1] = (1<<128)-1
                mach.regs[0] = 0xDEADBEEF12345678
                mach.step(row)
                self.assertEqual(mach.xmm[1], 0x12345678)
if __name__ == "__main__":
    unittest.main()
