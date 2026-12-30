import inspect, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import re010_tag_or_content_key_115 as key_mod
import re010_tagged_content_visitor_115 as visitor_mod

def machine(mod):
    m = mod.Machine.__new__(mod.Machine)
    m.flags = dict(z=0, c=0, s=0, o=0, p=0, a=1)
    return m

class LogicUndefAfTest(unittest.TestCase):
    def test_af_slot_initialised_in_both(self):
        for mod in (key_mod, visitor_mod):
            self.assertIn('a=0', inspect.getsource(mod.Machine))
    def test_logic_poisons_af_key(self):
        m = machine(key_mod); m.setf(64, 0x10 & 0x0F)
        self.assertIsNone(m.flags['a'])
    def test_logic_poisons_af_visitor(self):
        m = machine(visitor_mod); m.setf(32, 0)
        self.assertIsNone(m.flags['a'])
    def test_add_sub_define_af_key(self):
        m = machine(key_mod)
        m.setf(64, 0x0F + 1, 0x0F, 1, 'add'); self.assertEqual(m.flags['a'], 1)
        m.setf(64, 0x10 - 1, 0x10, 1, 'sub'); self.assertEqual(m.flags['a'], 1)
        m.setf(64, 0x11 - 1, 0x11, 1, 'sub'); self.assertEqual(m.flags['a'], 0)
    def test_add_sub_define_af_visitor(self):
        m = machine(visitor_mod)
        m.setf(32, 0x0E + 1, 0x0E, 1, 'add'); self.assertEqual(m.flags['a'], 0)
        m.setf(32, 0x0F + 2, 0x0F, 2, 'add'); self.assertEqual(m.flags['a'], 1)
        m.setf(32, 0x20 - 1, 0x20, 1, 'sub'); self.assertEqual(m.flags['a'], 1)

if __name__ == '__main__':
    unittest.main()
