import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['vault_withdraw_gate_115', 'vault_amount_helper115', 'vault_base_conversion115', 'risk_position_family115', 'risk_position_ratio115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):

    def test_op(self):
        import struct
        bits=lambda x: struct.unpack("<Q",struct.pack("<d",x))[0]
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                row=dec(m,"f20fc2c100"); self.assertEqual(row.op,"cmpeqsd")
                mach=m.Machine(None); mach.xmm[0]=bits(1.5); mach.xmm[1]=bits(1.5); mach.step(row)
                self.assertEqual(mach.xmm[0]&((1<<64)-1),(1<<64)-1)
                mach=m.Machine(None); mach.xmm[0]=bits(1.5); mach.xmm[1]=bits(2.5); mach.step(row)
                self.assertEqual(mach.xmm[0]&((1<<64)-1),0)

if __name__ == "__main__":
    unittest.main()
