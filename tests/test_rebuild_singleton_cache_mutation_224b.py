import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('rebuild_replace_56120_115')
class T(unittest.TestCase):
 def test_bad(self):
  s=m.Singleton(); rec=s.get([]); rec['first_slot']='evil'
  with self.assertRaises(ValueError): s.get([])
  self.assertEqual(s.builds,1)
 def test_ok(self):
  s=m.Singleton()
  self.assertEqual(s.get([])['first_slot'],'record_a+0x10')
  self.assertEqual(s.get([])['first_slot'],'record_a+0x10')
  self.assertEqual(s.builds,1)
