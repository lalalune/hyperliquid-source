import inspect, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import re010_env79_variant_matchers_115 as env_mod
import transport_poll_shells_115 as transport_mod

class LogicUndefAfTest(unittest.TestCase):
    def test_af_slot_initialised_in_both(self):
        self.assertIn('a=0', inspect.getsource(env_mod.Machine))
        self.assertIn('self.af = 0', inspect.getsource(transport_mod.Machine))
    def test_logic_poisons_af_env79(self):
        m = env_mod.Machine.__new__(env_mod.Machine)
        m.flags = dict(z=0, c=1, s=0, o=1, p=0, a=1)
        m.setf(64, 0x10 & 0x0F)
        self.assertIsNone(m.flags['a'])
        self.assertEqual((m.flags['c'], m.flags['o']), (0, 0))
    def test_add_sub_define_af_env79(self):
        m = env_mod.Machine.__new__(env_mod.Machine)
        m.flags = dict(z=0, c=0, s=0, o=0, p=0, a=None)
        m.setf(64, 0x0F + 1, 0x0F, 1, 'add'); self.assertEqual(m.flags['a'], 1)
        m.setf(64, 0x10 - 1, 0x10, 1, 'sub'); self.assertEqual(m.flags['a'], 1)
        m.setf(64, 0x11 - 1, 0x11, 1, 'sub'); self.assertEqual(m.flags['a'], 0)
    def test_adc_sbb_define_af_env79_source(self):
        src = inspect.getsource(env_mod.Machine)
        self.assertIn("(a & 0xF) + (b & 0xF) + carry > 0xF", src)
        self.assertIn("(a & 0xF) < (b & 0xF) + carry", src)
    def test_logic_poisons_af_transport(self):
        m = transport_mod.Machine.__new__(transport_mod.Machine)
        m.flags = 0; m.af = 1
        m.setflags(0, 4, False)  # logic/shift/mul path: af defaults to poison
        self.assertIsNone(m.af)
    def test_defined_af_transport(self):
        m = transport_mod.Machine.__new__(transport_mod.Machine)
        m.flags = 0; m.af = None
        m.setflags(0x10, 4, False, int((0x0F & 0xF) + (1 & 0xF) > 0xF))
        self.assertEqual(m.af, 1)
        src = inspect.getsource(transport_mod.Machine)
        self.assertIn("r, carry, af = x ^ y, False, None", src)
        self.assertIn("r, carry, af = x & y, False, None", src)
        self.assertIn("(x & 0xF) + (y & 0xF) + cin > 0xF", src)
        self.assertIn("(x & 0xF) < (y & 0xF) + borrow", src)

if __name__ == '__main__':
    unittest.main()
