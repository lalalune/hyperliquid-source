import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import abci_step_observer_window_115 as m
class Tail(unittest.TestCase):
 def run_stores(self,raw,disp=0x11223344):
  m.text=lambda data:(0x1000,raw)
  return m.byte_stores(b"",disp)
 def test_c6_without_imm8_at_tail_not_a_store(self):
  raw=bytes([0xc6,0x80])+struct.pack("<I",0x11223344)
  self.assertEqual(self.run_stores(raw),[])
 def test_c6_with_imm8_still_found(self):
  raw=bytes([0xc6,0x80])+struct.pack("<I",0x11223344)+bytes([0x2a])
  self.assertEqual(self.run_stores(raw),[0x1000])
 def test_88_form_at_tail_still_found(self):
  raw=bytes([0x88,0x80])+struct.pack("<I",0x11223344)
  self.assertEqual(self.run_stores(raw),[0x1000])
if __name__=="__main__": unittest.main()
