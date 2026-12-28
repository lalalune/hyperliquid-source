import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('dboptions_groups_115')
class T(unittest.TestCase):
 def test_bad(self):
  vec=m.GroupVector()
  with self.assertRaises(ValueError):
   vec.register('MutableDBOptions',0x20,0,19)
  self.assertEqual(vec.size,0)
 def test_ok(self):
  vec=m.build_dboptions_configurable()
  self.assertEqual((vec.size,vec.capacity),(2,2))
