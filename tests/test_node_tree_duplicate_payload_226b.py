import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('node_tree_teardown_55aa0_115')
class T(unittest.TestCase):
 def test_bad(self):
  root=m.Node(payload='p',next=m.Node(payload='p'))
  events=[]
  with self.assertRaises(ValueError): m.destroy(root,events.append)
  self.assertEqual(events,[])
 def test_ok(self):
  root=m.Node(payload='a',next=m.Node(payload='b'))
  events=[]; m.destroy(root,events.append)
  self.assertEqual([e for e in events if e[0]=='release'],
                   [('release','a'),('release','b')])
