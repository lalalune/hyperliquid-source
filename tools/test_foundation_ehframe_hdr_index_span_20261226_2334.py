import struct, sys, types, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
_U=1<<64
import foundation_ehframe_hdr_index as m
def _entry(**kw):
 e=dict(index=1,name='.eh_frame',type=1,flags=2,addr=_U-4096,offset=0,size=8192,link=0,info=0,align=4096,entsize=0)
 e.update(kw); return [e]
class Span(unittest.TestCase):
 def test_wrap(self):
  with self.assertRaisesRegex(AssertionError,"wraps"): m._section_identity(_entry(),'.eh_frame')
 def test_complete(self):
  self.assertEqual(m._section_identity(_entry(addr=8192,size=16,align=8192),'.eh_frame')['addr'],8192)

if __name__=='__main__': unittest.main()
