import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['vault_base_conversion115', 'vault_withdraw_gate_115', 'const_name_flow_115', 'prune_user_states_115', 'oi_price_gate_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class BitTestTest(unittest.TestCase):
    def test_register_and_immediate_forms(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                self.assertEqual(dec(m, "480fa3ca").op, "bt")
                self.assertEqual(dec(m, "480fabca").op, "btsr")
                self.assertEqual(dec(m, "480fb3ca").op, "btr")
                self.assertEqual(dec(m, "480fbbca").op, "btc")
                mach = m.Machine(None); mach.regs[2] = 0; mach.regs[1] = 5
                mach.step(dec(m, "480fabca"))
                self.assertEqual(mach.regs[2], 1 << 5); self.assertFalse(mach.cf)
                mach = m.Machine(None); mach.regs[2] = 1 << 5; mach.regs[1] = 5
                mach.step(dec(m, "480fb3ca"))
                self.assertEqual(mach.regs[2], 0); self.assertTrue(mach.cf)
                mach = m.Machine(None); mach.regs[2] = 0; mach.regs[1] = 69
                mach.step(dec(m, "480fbbca"))
                self.assertEqual(mach.regs[2], 1 << 5)
                mach = m.Machine(None); mach.regs[0] = 1 << 3
                mach.step(dec(m, "480fa3c0"))  # bt rax, rax -> bit 8 clear
                self.assertFalse(mach.cf)
                # immediate group 0F BA /4-/7 on rax
                mach = m.Machine(None); mach.regs[0] = 0
                mach.step(dec(m, "480fbae807"))  # bts rax, 7
                self.assertEqual(mach.regs[0], 1 << 7)
                mach.step(dec(m, "480fbae007"))  # bt rax, 7
                self.assertTrue(mach.cf)
                mach.step(dec(m, "480fbaf007"))  # btr rax, 7
                self.assertEqual(mach.regs[0], 0); self.assertTrue(mach.cf)
                mach.step(dec(m, "480fbaf807"))  # btc rax, 7
                self.assertEqual(mach.regs[0], 1 << 7); self.assertFalse(mach.cf)
if __name__ == "__main__":
    unittest.main()
