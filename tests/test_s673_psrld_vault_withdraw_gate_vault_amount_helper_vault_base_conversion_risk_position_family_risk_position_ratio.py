import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['vault_withdraw_gate_115', 'vault_amount_helper115', 'vault_base_conversion115', 'risk_position_family115', 'risk_position_ratio115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):

    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                row=dec(m,"660f72d002"); self.assertEqual(row.op,"psrld")
                mach=m.Machine(None); mach.xmm[0]=0x80000000800000008000000080000000; mach.step(row)
                self.assertEqual(mach.xmm[0],0x20000000200000002000000020000000)

if __name__ == "__main__":
    unittest.main()
