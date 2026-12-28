import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import struct
m=load('tag13_query_2cf0_115')
class T(unittest.TestCase):
 def test_bad(self):
  elements=[]
  def cb():
   elements.append(lambda: 9)
   return 7
  elements.append(cb)
  self.assertEqual(m.build_s2(elements),struct.pack('<I',7))
 def test_ok(self):
  self.assertEqual(m.build_s2([lambda:1,lambda:2]),
                   struct.pack('<II',1,2))
