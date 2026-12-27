import struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_U=1<<64
import foundation_libstdcxx_abi as m
def _entry(**kw):
 e=dict(index=1,header_offset=0,type=1,flags=6,addr=4096,offset=0,size=16,link=0,info=0,align=8192,entsize=0)
 e.update(kw); return {'.text':[e]}
class Span(unittest.TestCase):
 def test_misaligned(self):
  with self.assertRaisesRegex(AssertionError,"sh_addralign"): m._section_identity(_entry(),'.text')
 def test_wrap(self):
  with self.assertRaisesRegex(AssertionError,"wraps"):
   m._section_identity(_entry(addr=_U-4096,size=8192,align=4096),'.text')
 def test_complete(self):
  self.assertEqual(m._section_identity(_entry(addr=8192),'.text')['addr'],8192)

if __name__=='__main__': unittest.main()
