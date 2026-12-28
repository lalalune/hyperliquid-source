import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('sibling_getters_115')
class T(unittest.TestCase):
 def test_bad(self):
  nodes={'a':{'payload':1,'next':'HEADER'}}
  calls=[]
  def cb(payload):
   calls.append(payload)
   if len(calls)<=5:
    nid='n%d'%len(calls);nodes[nid]={'payload':1,'next':'HEADER'}
    # relink the node just visited into the freshly added one
    for e in nodes.values():
     if e['next']=='HEADER' and e is not nodes[nid]:e['next']=nid
   return 1
  with self.assertRaises(ValueError):m.list_sum({'first':'a'},nodes,cb)
 def test_ok(self):
  nodes={'a':{'payload':2,'next':'b'},'b':{'payload':3,'next':'HEADER'}}
  self.assertEqual(m.list_sum({'first':'a'},nodes,lambda p:p),5)
