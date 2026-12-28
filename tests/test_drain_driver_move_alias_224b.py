import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('drain_driver_115')
class T(unittest.TestCase):
 def test_bad(self):
  inner={'refcount':2,'list':[1]}; outer={'inner':inner}; inited=[]
  with self.assertRaises(ValueError):
   m.prepare(outer,lambda o,i:i,lambda n:inited.append(n))
  self.assertIs(outer['inner'],inner); self.assertEqual(inner['refcount'],2)
  self.assertEqual(inited,[])
 def test_ok(self):
  inner={'refcount':2,'list':[1]}; outer={'inner':inner}
  new=m.prepare(outer,lambda o,i:{'refcount':1,'list':[]},lambda n:None)
  self.assertIs(outer['inner'],new); self.assertEqual(inner['refcount'],1)
