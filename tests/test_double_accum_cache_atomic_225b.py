import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('double_accumulation_115')
class T(unittest.TestCase):
 def state(self,index,count):
  return {'flag':0,'groups':[[5]],'count':count,'level0':0,
          'index':index,'cache':999}
 def test_bad(self):
  obj=self.state([],10)
  with self.assertRaises(ValueError):
   m.run(obj,{'count70':0,'threshold':0})
  self.assertEqual(obj['cache'],999)
 def test_ok(self):
  obj=self.state([100],1)
  m.run(obj,{'count70':0,'threshold':0})
  self.assertEqual(obj['cache'],5)
