import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('string_field_refresh_54d10_115')
class T(unittest.TestCase):
 def test_bad(self):
  v={'data':b'hello','heap':True,'capacity':8}
  with self.assertRaises(ValueError):m.assign_produced(v,v)
 def test_ok(self):
  dest={'data':b'old','heap':True,'capacity':4}
  prod={'data':b'new-value','heap':True,'capacity':16}
  new,frees=m.assign_produced(dest,prod)
  self.assertEqual(new,prod);self.assertEqual(frees,[('old',5)])
  short={'data':b'hi','heap':False,'capacity':None}
  self.assertEqual(m.assign_produced(short,short)[0],short)
