import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('deep_tree_teardown_55d50_115')
class T(unittest.TestCase):
 def test_bad(self):
  child=m.Node('child'); sibling=m.Node('sibling')
  root=m.Node('root',down=child,next=sibling)
  class E(list):
   def append(self,x):
    super().append(x)
    if len(self)==1: root.next=child
  ev=E(); m.teardown(root,ev)
  self.assertTrue(child.disposed and root.disposed and sibling.disposed)
  self.assertEqual([e[1] for e in ev if e[0]=='delete_node'],['child','root','sibling'])
 def test_ok(self):
  child=m.Node('child'); sibling=m.Node('sibling')
  root=m.Node('root',down=child,next=sibling); ev=[]
  m.teardown(root,ev)
  self.assertEqual([e[1] for e in ev if e[0]=='delete_node'],['child','root','sibling'])
