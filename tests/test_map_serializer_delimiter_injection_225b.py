import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('map_serializer_7630_115')
class T(unittest.TestCase):
 def entry(self,name,value):
  return {'verification':0,'flags':0,'type':21,'name':name,'value':value,
          'serialize_error':0,'rec_d9_bit0':False,'rec_d9_bit7':False}
 def test_bad(self):
  with self.assertRaises(ValueError):
   m.serialize_map([self.entry('a; b','1')])
  with self.assertRaises(ValueError):
   m.serialize_map([self.entry('a','1; x=2')])
 def test_ok(self):
  self.assertEqual(m.serialize_map([self.entry('a','1')]),(0,'a=1; '))
  self.assertEqual(m.serialize_map([self.entry('a','')]),(0,''))
