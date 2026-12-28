import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('record_string_vector_triple_5ae50_115')
def holder(cap):
 vec={"elems":[],"begin":0x1000,"cap":cap}
 rec={"v50":dict(vec),"v38":dict(vec),"v08":dict(vec)}
 return {"records":[rec],"begin":0x2000,"cap":0x2000}
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.destroy(holder(0x0FF0))
 def test_ok(self):
  self.assertEqual(m.destroy(holder(0x1040)),
   [("free_span",0x40)]*3+[("free_span",0)])
