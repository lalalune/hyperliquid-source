import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('destructor_5d5e5d0_115')
class T(unittest.TestCase):
 def obj(self,node):
  return {'trees':{0x318:node,0x2e8:None},
   'strings':{o:m.StringField('inline') for o in m.STRING_OFFSETS}}
 def test_bad(self):
  node=m.Node('n0'); del node.str_b
  with self.assertRaises(ValueError): m.destroy_object(self.obj(node))
 def test_ok(self):
  self.assertEqual(m.destroy_object(self.obj(m.Node('n0'))),
   [('delete-node','n0',0x60)])
