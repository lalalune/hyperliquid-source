import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['vault_amount_helper115', 'vault_base_conversion115', 'vault_withdraw_gate_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):

    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m=importlib.import_module(name)
                row=dec(m,"660f1700"); self.assertEqual(row.op,"movhpsout")
                mach=m.Machine(None); mach.regs[0]=m.HEAP_BASE; mach.xmm[0]=0x1122334455667788<<64|0x99
                mach.step(row); self.assertEqual(mach.memory.read(m.HEAP_BASE,8),0x1122334455667788)
                with self.assertRaises(Exception): dec(m,"660f17c0")

if __name__ == "__main__":
    unittest.main()
