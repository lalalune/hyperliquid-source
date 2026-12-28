import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('arena_allocate_605d930_115')
class T(unittest.TestCase):
 def test_bad(self):
  a=m.Arena(end=0x100,remaining=0x200)
  with self.assertRaises(ValueError):
   m.arena_allocate(a,0x180,lambda s,z:None)
  self.assertEqual((a.end,a.remaining),(0x100,0x200))
 def test_ok(self):
  a=m.Arena(end=0x1000,remaining=0x200)
  self.assertEqual(m.arena_allocate(a,0x80,lambda s,z:None),0xF80)
  self.assertEqual((a.end,a.remaining),(0xF80,0x180))
