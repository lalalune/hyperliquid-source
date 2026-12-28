import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('tree_teardown_hook_115')
class T(unittest.TestCase):
 def test_bad(self):
  calls=[]; errors=[]
  def hook(member,member2,arg):
   calls.append(member.name)
   if len(calls)==1:
    try: m.destroy_chain(head)
    except ValueError as e: errors.append(str(e))
  head=m.Node('root',hook=hook)
  events=m.destroy_chain(head)
  self.assertEqual(calls,['root']); self.assertEqual(len(errors),1)
  self.assertEqual(events,[('hook','root',3),('node','root',0x48)])
 def test_ok(self):
  child=m.Node('child'); head=m.Node('root',child=child)
  self.assertEqual(m.node_order(head),['child','root'])
