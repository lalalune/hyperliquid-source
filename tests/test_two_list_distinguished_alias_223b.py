import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('two_list_aggregate_115')
class T(unittest.TestCase):
 def test_bad(self):
  d=m.Payload(2,0,0)
  with self.assertRaises(ValueError): m.aggregate([m.Payload(1,0,0)],[d],d)
 def test_ok(self):
  self.assertEqual(m.aggregate([m.Payload(1,0,0)],[m.Payload(2,0,0)],m.Payload(2,0,0)),1)
