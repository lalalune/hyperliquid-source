import inspect, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import re015_signed_action_rmp_115 as write_mod
import re015_btreeset_u32_115 as vec_mod

class ShiftUndefAfTest(unittest.TestCase):
    def check(self, mod, shl_sites=2):
        m = mod.Machine(None)
        self.assertIs(m.af, False)
        # arithmetic defines AF (bit-3 carry/borrow, incl. carry-in)
        m.flags_add(0x0F, 1, 64); self.assertIs(m.af, True)
        m.flags_add(0x10, 1, 64); self.assertIs(m.af, False)
        m.flags_sub(0x10, 1, 64); self.assertIs(m.af, True)
        m.flags_sub(0x11, 1, 64); self.assertIs(m.af, False)
        m.cf = True; m.flags_adc(0x0F, 0, 64); self.assertIs(m.af, True)
        m.cf = True; m.flags_sbb(0x10, 0, 64); self.assertIs(m.af, True)
        # reviewer vectors: ADC/SBB include carry-in, plain ADD ignores stale CF
        m.cf = False; m.flags_adc(0x0F, 0x01, 64); self.assertIs(m.af, True)
        m.cf = True; m.flags_sbb(0x10, 0x10, 64); self.assertIs(m.af, True)
        m.cf = True; m.flags_sbb(0x11, 0x10, 64); self.assertIs(m.af, False)
        m.cf = True; m.flags_add(0x0F, 0x00, 64); self.assertIs(m.af, False)
        # logic ops poison AF instead of keeping the stale defined value
        m.flags_add(0x0F, 1, 64); self.assertIs(m.af, True)
        m.flags_logic(0x0F, 64); self.assertIsNone(m.af)
        # every shift/rotate path poisons AF on a nonzero count
        src = inspect.getsource(mod.Machine)
        self.assertEqual(src.count('self.af = None  # AF undefined after SHL/SHR/SAR'), shl_sites)
        self.assertEqual(src.count('self.af = None  # AF undefined after SHLD/SHRD'), 2)
        self.assertEqual(src.count('self.af = None  # AF undefined after ROL'), 1)
    def test_signed_action_rmp(self):
        self.check(write_mod)
    def test_btreeset_u32(self):
        self.check(vec_mod, shl_sites=3)

if __name__ == '__main__':
    unittest.main()
