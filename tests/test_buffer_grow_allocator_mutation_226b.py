import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('buffer_grow_963a10_115')
class T(unittest.TestCase):
 def test_bad(self):
  buf=m.Buffer(capacity=4,data_ptr=0x1000,length=4)
  def allocator(*args):
   buf.capacity=999; buf.data_ptr=0x999; return (0,0x2000,0)
  with self.assertRaises(ValueError):
   m.grow(buf,4,1,1,1,allocator)
  self.assertEqual((buf.capacity,buf.data_ptr),(999,0x999))
 def test_ok(self):
  buf=m.Buffer(capacity=4,data_ptr=0x1000,length=4)
  cap=m.grow(buf,4,1,1,1,lambda *args:(0,0x2000,0))
  self.assertEqual(cap,8); self.assertEqual((buf.capacity,buf.data_ptr),(8,0x2000))
