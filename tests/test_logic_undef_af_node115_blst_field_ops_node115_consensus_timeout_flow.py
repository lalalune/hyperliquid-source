import inspect, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import node115_blst_field_ops as blst
import node115_consensus_timeout_flow as cons

def blst_cpu():
    m = blst.Cpu.__new__(blst.Cpu)
    m.cf = m.zf = m.sf = m.of = m.pf = 0
    m.af = 1
    return m

def cons_machine():
    m = cons.Machine.__new__(cons.Machine)
    m.cf = m.zf = m.sf = m.of = m.pf = False
    m.af = True
    return m

class LogicUndefAfTest(unittest.TestCase):
    def test_af_slot_initialised_in_both(self):
        self.assertIn('self.af = 0', inspect.getsource(blst.Cpu))
        self.assertIn('self.af = False', inspect.getsource(cons.Machine))
    def test_logic_poisons_af_blst(self):
        m = blst_cpu(); m.flags_logic(0x10 & 0x0F, 64)
        self.assertIsNone(m.af)
        m = blst_cpu(); m.alu('xor', 0xFF, 0x0F, 32)
        self.assertIsNone(m.af)
    def test_logic_poisons_af_cons(self):
        m = cons_machine(); m.set_logic(0, 8)
        self.assertIsNone(m.af)
    def test_add_sub_define_af_blst(self):
        m = blst_cpu()
        m.alu('add', 0x0F, 1, 64); self.assertEqual(m.af, 1)
        m.alu('add', 0x0E, 1, 64); self.assertEqual(m.af, 0)
        m.alu('sub', 0x10, 1, 64); self.assertEqual(m.af, 1)
        m.alu('sub', 0x11, 1, 64); self.assertEqual(m.af, 0)
        m.cf = 1; m.alu('adc', 0x0F, 0, 64); self.assertEqual(m.af, 1)
        m.cf = 1; m.alu('sbb', 0x10, 0, 64); self.assertEqual(m.af, 1)
    def test_add_sub_define_af_cons(self):
        m = cons_machine()
        m.add_sub(0x0F, 1, 0, 8, False); self.assertTrue(m.af)
        m.add_sub(0x0E, 1, 0, 8, False); self.assertFalse(m.af)
        m.add_sub(0x10, 1, 0, 8, True); self.assertTrue(m.af)
        m.add_sub(0x11, 1, 0, 8, True); self.assertFalse(m.af)
        m.add_sub(0x0F, 0, 1, 8, False); self.assertTrue(m.af)
        m.add_sub(0x10, 0, 1, 8, True); self.assertTrue(m.af)

if __name__ == '__main__':
    unittest.main()
