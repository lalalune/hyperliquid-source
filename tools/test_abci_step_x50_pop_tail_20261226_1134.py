import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import abci_step_observer_x50_115 as m
class Tail(unittest.TestCase):
 def test_pop_r15_in_final_two(self):
  self.assertEqual(m.writes_r15(bytes([0x90,0x41,0x5f])),[1])
 def test_three_byte_form_still_found(self):
  self.assertEqual(m.writes_r15(bytes([0x49,0x89,0xc7])),[0])
if __name__=="__main__": unittest.main()
