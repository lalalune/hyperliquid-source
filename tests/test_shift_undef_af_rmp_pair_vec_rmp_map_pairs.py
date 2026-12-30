import inspect, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import rmp_pair_vec_115 as pair_mod
import rmp_map_pairs_115 as map_mod

class ShiftUndefAfTest(unittest.TestCase):
    def check(self, mod, shl_sites):
        m = mod.Machine(None)
        self.assertIs(m.af, False)
        m.flags_add(0x0F, 1, 64); self.assertIs(m.af, True)
        m.flags_add(0x10, 1, 64); self.assertIs(m.af, False)
        m.flags_sub(0x10, 1, 64); self.assertIs(m.af, True)
        m.flags_sub(0x11, 1, 64); self.assertIs(m.af, False)
        m.cf = True; m.flags_adc(0x0F, 0, 64); self.assertIs(m.af, True)
        m.cf = True; m.flags_sbb(0x10, 0, 64); self.assertIs(m.af, True)
        src = inspect.getsource(mod.Machine)
        self.assertEqual(src.count('self.af = None  # AF undefined after SHL/SHR/SAR'), shl_sites)
        self.assertEqual(src.count('self.af = None  # AF undefined after SHLD/SHRD'), 2)
        self.assertEqual(src.count('self.af = None  # AF undefined after ROL'), 1)
    def test_rmp_pair_vec(self):
        self.check(pair_mod, shl_sites=2)
    def test_rmp_map_pairs(self):
        self.check(map_mod, shl_sites=1)

if __name__ == '__main__':
    unittest.main()
