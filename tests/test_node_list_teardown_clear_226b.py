import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('node_list_teardown_5aff0_115')
class T(unittest.TestCase):
 def test_bad(self):
  holder={'nodes':[object(),object()],'begin':0x1000,'count':2,'inline':False}
  first=m.destroy(holder)
  self.assertEqual(first,[('free',16),('free',16),('zero',16),('free_span',16)])
  second=m.destroy(holder)
  self.assertNotIn(('free',16),second)
  self.assertTrue(all(size==0 for _kind,size in second))
 def test_ok(self):
  holder={'nodes':[],'begin':0x1000,'count':1,'inline':True}
  self.assertEqual(m.destroy(holder),[('zero',8)])
