import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('chain_walk_51ea0_115')
class T(unittest.TestCase):
 def run_walk(self,virtual,events):
  src={'field_0x418':1,'field_0x420':0,'field_0x330':object(),
       'head':m.Node('n0',0x1111)}
  return m.chain_walk(bytearray(16),src,0x2222,lambda a,b:object(),
   lambda slot,v:m.TempString(0x5000,0x20,False),virtual,events)
 def test_bad(self):
  events=[]
  def virtual(dest,node,temp):
   temp.inline=True; temp.capacity='bogus'
   raise RuntimeError('callee failed')
  with self.assertRaises(RuntimeError): self.run_walk(virtual,events)
  self.assertIn('delete temp pointer size 33',events)
 def test_ok(self):
  events=[]
  self.assertEqual(self.run_walk(lambda d,n,t:None,events),'returned')
  self.assertIn('delete temp pointer size 33',events)
