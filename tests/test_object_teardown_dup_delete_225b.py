import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('object_teardown_50170_115')
class T(unittest.TestCase):
 def test_bad(self):
  obj=m.empty_obj()
  obj['str_228']=m.String(0x5000,0x20,True)
  obj['str_208']=m.String(0x5000,0x20,True)
  with self.assertRaises(ValueError): m.object_teardown(obj)
 def test_ok(self):
  obj=m.empty_obj()
  obj['str_228']=m.String(0x5000,0x20,True)
  obj['str_208']=m.String(0x6000,0x10,True)
  self.assertEqual(m.object_teardown(obj),
   [('delete',0x5000,0x21),('delete',0x6000,0x11)])
