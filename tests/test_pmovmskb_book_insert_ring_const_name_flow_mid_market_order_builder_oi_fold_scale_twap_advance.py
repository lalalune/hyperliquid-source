import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['book_insert_ring_115', 'const_name_flow_115', 'mid_market_order_builder_115', 'oi_fold_scale_115', 'twap_advance_115']
def dec(m, hexcode):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class PmovmskbTest(unittest.TestCase):
    def test_form(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "660fd7ca")  # pmovmskb ecx, xmm2
                self.assertEqual(row.op, "pmovmskb")
                mach = m.Machine(None)
                mach.xmm[2] = int.from_bytes(bytes([0x80, 0x7F] * 8), "little")
                mach.regs[1] = (1 << 64) - 1
                mach.step(row)
                self.assertEqual(mach.regs[1], 0x5555)
                with self.assertRaises(m.EvidenceError):
                    dec(m, "660fd708")  # memory operand refused
if __name__ == "__main__":
    unittest.main()
