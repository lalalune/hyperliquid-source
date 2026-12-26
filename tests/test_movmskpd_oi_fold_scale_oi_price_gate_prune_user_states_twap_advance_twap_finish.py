import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['oi_fold_scale_115', 'oi_price_gate_115', 'prune_user_states_115', 'twap_advance_115', 'twap_finish_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class MovmskpdTest(unittest.TestCase):
    def test_sign_bits(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "660f50ca")  # movmskpd ecx, xmm2
                self.assertEqual(row.op, "movmskpd")
                for value, expect in [(0, 0), (1 << 63, 1), (1 << 127, 2),
                                      ((1 << 127) | (1 << 63), 3),
                                      ((1 << 62) | (1 << 126), 0)]:
                    mach = m.Machine(None); mach.xmm[2] = value; mach.regs[1] = 0xdead
                    mach.step(row)
                    self.assertEqual(mach.regs[1], expect)
if __name__ == "__main__":
    unittest.main()
