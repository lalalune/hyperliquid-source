import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('cow_move_helper_12840_115')
def setup():
 mem=bytearray(0x1000)
 def wr(a,v): mem[a:a+8]=v.to_bytes(8,'little')
 wr(0x100,0x200); wr(0x108,0x218)
 wr(0x200,0x218); wr(0x208,0x100); wr(0x210,0xAA)
 wr(0x218,0x100); wr(0x220,0x200); wr(0x228,0xBB)
 wr(0x300,0x300); wr(0x308,0x300)
 return mem
class Dup:
 def alloc(self,size): return 0x400
class Bump:
 def __init__(self): self.next=0x400
 def alloc(self,size):
  a=self.next; self.next+=0x18; return a
class T(unittest.TestCase):
 def test_bad(self):
  mem=setup()
  with self.assertRaises(ValueError):
   m.list_copy_range(mem,0x300,0x300,0x200,0x100,Dup())
 def test_ok(self):
  mem=setup()
  m.list_copy_range(mem,0x300,0x300,0x200,0x100,Bump())
  self.assertEqual(int.from_bytes(mem[0x310:0x318],'little'),2)
  self.assertEqual(int.from_bytes(mem[0x410:0x418],'little'),0xAA)
  self.assertEqual(int.from_bytes(mem[0x428:0x430],'little'),0xBB)
