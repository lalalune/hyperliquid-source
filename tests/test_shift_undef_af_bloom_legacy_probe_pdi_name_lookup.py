import inspect, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import bloom_legacy_probe115 as bloom
import pdi_name_lookup115 as pdi

class ShiftUndefAfTest(unittest.TestCase):
    def test_bloom(self):
        m = bloom.Machine(None)
        self.assertIs(m.af, False)
        m.flags_add(0x0F, 1, 64); self.assertIs(m.af, True)
        m.flags_add(0x10, 1, 64); self.assertIs(m.af, False)
        m.flags_sub(0x10, 1, 64); self.assertIs(m.af, True)
        m.flags_sub(0x11, 1, 64); self.assertIs(m.af, False)
        m.cf = True; m.flags_sbb(0x10, 0, 64); self.assertIs(m.af, True)
        src = inspect.getsource(bloom.Machine)
        self.assertEqual(src.count('self.af = None  # AF undefined after SHL/SHR/SAR/ROL'), 1)
        self.assertEqual(src.count('self.af = None  # AF undefined after SHL/SHR/SAR\n'), 1)
    def test_pdi(self):
        src = inspect.getsource(pdi.run_body)
        self.assertIn("'AF': 0", src)
        self.assertEqual(src.count("flags['AF'] = None  # AF undefined after SHL"), 1)
        self.assertIn("flags['AF'] = int((a & 0xF) < (b & 0xF))", src)
        self.assertIn("flags['AF'] = int(((old & 0xF) + (rhs & 0xF)) > 0xF)", src)
        self.assertIn("flags['AF'] = int((old & 0xF) == 0xF)", src)

if __name__ == '__main__':
    unittest.main()
