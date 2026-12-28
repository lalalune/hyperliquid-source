import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('chain_length_getter_115')
calls=[0]
class Tok:
 def __hash__(self):
  calls[0]+=1; return 12345
class T(unittest.TestCase):
 def test_bad(self):
  tok=Tok(); chain={tok:tok}; calls[0]=0
  with self.assertRaises(ValueError): m.chain_length_getter({'field788':{'field28':tok}},{},chain)
  self.assertEqual(calls[0],0)
 def test_ok(self):
  out=[None]
  self.assertEqual(m.chain_length_getter({'field788':{'field28':'a'}},out,{'a':'b','b':'a'}),1)
  self.assertEqual(out,[1])
