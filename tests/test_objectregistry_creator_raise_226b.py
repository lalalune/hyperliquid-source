import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('objectregistry_lifecycle_115')
class T(unittest.TestCase):
 def test_bad(self):
  reg=m.ObjectRegistry(); seen={}
  def creator(library,name):
   seen['library']=library; raise RuntimeError('boom')
  with self.assertRaises(RuntimeError): reg.add_library('lib',creator)
  self.assertEqual(seen['library'].cb.use,1)
 def test_ok(self):
  reg=m.ObjectRegistry(); seen={}
  def creator(library,name):
   seen['library']=library; return 0
  self.assertEqual(reg.add_library('lib',creator),0)
  self.assertEqual(seen['library'].cb.use,1)
  self.assertEqual(reg.names,['lib'])
