import inspect, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import risk_outcome_set_115 as risk_mod
import evm_tx_rmp_structs_115 as tx_mod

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
    def test_risk_outcome_set(self):
        self.check(risk_mod, shl=1, shld=2, rol=1)  # ROL/ROR/RCL/RCR site
    def test_evm_tx_rmp_structs(self):
        self.check(tx_mod, shl=1, shld=2, rol=1)

if __name__ == '__main__':
    unittest.main()
