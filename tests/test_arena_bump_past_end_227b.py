import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('arena_allocate_aligned_115')
class T(unittest.TestCase):
 def test_bad(self):
  arena=m.Arena115(cursor=0x1000,remaining=64,end=0x1010)
  with self.assertRaises(ValueError): arena.allocate_aligned(32,0,None)
  self.assertEqual((arena.cursor,arena.remaining),(0x1000,64))
 def test_ok(self):
  arena=m.Arena115(cursor=0x1000,remaining=64,end=0x1040)
  self.assertEqual(arena.allocate_aligned(32,0,None),0x1000)
  self.assertEqual((arena.cursor,arena.remaining),(0x1020,32))
