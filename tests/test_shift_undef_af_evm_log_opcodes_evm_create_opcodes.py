import inspect, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import evm_log_opcodes_115 as log_mod
import evm_create_opcodes_115 as create_mod

class ShiftUndefAfTest(unittest.TestCase):
    def check(self, mod, shl, shld, rol):
        m = mod.Machine(None)
        self.assertIs(m.af, False)
        m.flags_add(0x0F, 1, 64); self.assertIs(m.af, True)
        m.flags_add(0x10, 1, 64); self.assertIs(m.af, False)
        m.flags_sub(0x10, 1, 64); self.assertIs(m.af, True)
        m.flags_sub(0x11, 1, 64); self.assertIs(m.af, False)
        m.cf = True; m.flags_adc(0x0F, 0, 64); self.assertIs(m.af, True)
        m.cf = True; m.flags_sbb(0x10, 0, 64); self.assertIs(m.af, True)
        src = inspect.getsource(mod.Machine)
        self.assertEqual(src.count('self.af = None  # AF undefined after SHL/SHR/SAR'), shl)
        self.assertEqual(src.count('self.af = None  # AF undefined after SHLD/SHRD'), shld)
        self.assertEqual(src.count('self.af = None  # AF undefined after ROL'), rol)
    def test_evm_log_opcodes(self):
        self.check(log_mod, shl=1, shld=1, rol=1)
    def test_evm_create_opcodes(self):
        self.check(create_mod, shl=1, shld=0, rol=0)
        m = create_mod.Machine(None)
        m.flags_add(0x0F, 1, 64); self.assertIs(m.af, True)
        m.flags_shift(4, 0x10, 0, 64); self.assertIs(m.af, True)  # count 0 keeps flags
        m.flags_shift(4, 0x10, 1, 64); self.assertIsNone(m.af)
        m.flags_shift(5, 0x10, 2, 64); self.assertIsNone(m.af)
        m.flags_shift(7, 0x10, 1, 64); self.assertIsNone(m.af)

if __name__ == '__main__':
    unittest.main()
