import struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_U=1<<64
def _sec(**kw):
 s=dict(name='.text',type=1,flags=6,addr=4096,offset=0,size=16,link=0,info=0,addralign=8192,entsize=0)
 s.update(kw); return s
import foundation_lsda_call_site as m
class Span(unittest.TestCase):
 def test_misaligned(self):
  with self.assertRaisesRegex(ValueError,"sh_addralign"):
   m._validate_section(bytes(16384),dict(_sec(),va=4096),'.text')
 def test_wrap(self):
  with self.assertRaisesRegex(ValueError,"wraps"):
   m._validate_section(bytes(16384),dict(_sec(),va=_U-4096,size=8192,addralign=4096),'.text')
 def test_complete(self):
  out=m._validate_section(bytes(16384),dict(_sec(),va=8192),'.text')
  self.assertEqual(out['va'],8192)

if __name__=='__main__': unittest.main()
