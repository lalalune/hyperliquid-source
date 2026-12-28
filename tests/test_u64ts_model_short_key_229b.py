import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import struct
m=load('u64ts_comparator_wrapper115')
def key(user,ts): return user+struct.pack('<Q',ts)
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.compare_model(b'abc',key(b'a',1))
  with self.assertRaises(ValueError): m.compare_timestamp_model(b'\x01',key(b'',1))
  with self.assertRaises(ValueError):
   m.compare_without_timestamp_model(key(b'a',1),2,b'a',False)
 def test_ok(self):
  self.assertEqual(m.compare_model(key(b'a',2),key(b'a',1)),-1)
  self.assertEqual(m.compare_model(key(b'b',1),key(b'a',9)),1)
  self.assertEqual(m.compare_timestamp_model(key(b'',1),key(b'',2)),-1)
