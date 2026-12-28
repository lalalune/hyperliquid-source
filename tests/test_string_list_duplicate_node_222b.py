import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('string_list_teardown_5a720_115')
def node():return {'a':{'inline':False,'capacity':3},'b':{'inline':True,'capacity':0}}
class T(unittest.TestCase):
 def test_bad(self):
  n=node()
  with self.assertRaises(ValueError):m.destroy_holder([n,n],'heap',2)
  shared={'inline':False,'capacity':3}
  with self.assertRaises(ValueError):m.destroy_holder([{'a':shared,'b':shared}],'heap',1)
 def test_ok(self):
  ops=m.destroy_holder([node(),node()],'heap',2)
  self.assertEqual(ops.count(('free_node',0x68)),2)
  self.assertEqual(ops.count(('free_string','a',4)),2)
