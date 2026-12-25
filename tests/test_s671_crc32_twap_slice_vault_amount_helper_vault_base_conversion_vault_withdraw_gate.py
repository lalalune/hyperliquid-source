import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['twap_slice_115', 'vault_amount_helper115', 'vault_base_conversion115', 'vault_withdraw_gate_115']
def dec(m, h):
    code = bytes.fromhex(h) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class T(unittest.TestCase):
    def test_op(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "f20f38f1c8")
                self.assertEqual(row.op, "crc32")
                mach = m.Machine(None)
                mach.regs[1] = 0
                mach.regs[0] = 0x34333231
                mach.step(row)
                crc = 0
                for index in range(4):
                    crc ^= 0x34333231 >> (8 * index) & 0xFF
                    for _ in range(8):
                        crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
                self.assertEqual(mach.regs[1], crc)
                row = dec(m, "f2480f38f1c8")
                self.assertEqual(row.op, "crc32")
if __name__ == "__main__":
    unittest.main()
