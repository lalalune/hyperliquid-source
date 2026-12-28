import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('sibling_driver_115')
class T(unittest.TestCase):
 def test_bad(self):
  inner={'position':'p','counter':1,'sum':7}
  def hook(node,pos):
   inner['counter']=10; inner['sum']=100
  m.pre_call(inner,{},lambda c:5,hook)
  self.assertEqual(inner['counter'],11); self.assertEqual(inner['sum'],105)
 def test_ok(self):
  inner={'position':'p','counter':1,'sum':7}
  m.pre_call(inner,{},lambda c:5,lambda node,pos:None)
  self.assertEqual(inner['counter'],2); self.assertEqual(inner['sum'],12)
