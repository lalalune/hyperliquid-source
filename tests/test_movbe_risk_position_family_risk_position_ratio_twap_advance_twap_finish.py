import importlib, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
MODULES = ['risk_position_family115', 'risk_position_ratio115', 'twap_advance_115', 'twap_finish_115']
def dec(m, hexcode):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    return m.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)
class MovbeTest(unittest.TestCase):
    def test_forms(self):
        for name in MODULES:
            with self.subTest(name):
                m = importlib.import_module(name)
                row = dec(m, "0f38f000")  # movbe eax, [rax]
                self.assertEqual(row.op, "movbe")
                mach = m.Machine(None)
                mach.memory.put_bytes(m.HEAP_BASE, bytes.fromhex("01020304"))
                mach.regs[0] = m.HEAP_BASE
                mach.step(row)
                self.assertEqual(mach.regs[0] & 0xFFFFFFFF, 0x01020304)
                row = dec(m, "0f38f108")  # movbe [rax], ecx
                mach = m.Machine(None); mach.regs[0] = m.HEAP_BASE; mach.regs[1] = 0xA1B2C3D4
                mach.step(row)
                self.assertEqual(mach.memory.bytes_at(m.HEAP_BASE, 4), bytes.fromhex("a1b2c3d4"))
                with self.assertRaises(m.EvidenceError):
                    dec(m, "0f38f0c2")  # movbe register operand refused
if __name__ == "__main__":
    unittest.main()
