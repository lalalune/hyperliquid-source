import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('mem_mapping_destructor_d4f70_115')
class T(unittest.TestCase):
 def env(self,calls):
  class E:
   def munmap(self,ptr,length): calls.append((ptr,length)); return 0
  return E()
 def test_bad(self):
  mem=(0x1000).to_bytes(8,'little')+(0).to_bytes(8,'little'); calls=[]
  with self.assertRaises(ValueError): m.mem_mapping_release(mem,0,self.env(calls))
  self.assertEqual(calls,[])
 def test_ok(self):
  mem=(0x1000).to_bytes(8,'little')+(0x2000).to_bytes(8,'little'); calls=[]
  self.assertEqual(m.mem_mapping_release(mem,0,self.env(calls)),0)
  self.assertEqual(calls,[(0x1000,0x2000)])
