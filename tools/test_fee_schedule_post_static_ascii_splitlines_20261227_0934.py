import importlib.util,sys,types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n in ['artifacts','elf_index','fde_extents','foundation_millis','fee_schedule_gate_static','fee_schedule_sources_static']:
 try: _f=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _f=None
 if _f is None:
  _m=_Dyn(_n); _m.ROOT=Path('.'); _m.sections=lambda data:[]; _m.fde_extents=lambda data:(None,[],None)
  _m.decode_export=lambda *a,**k:None; _m.require=lambda c,m:(_ for _ in ()).throw(ValueError(m)) if not c else None
  _m.code=lambda *a,**k:b''; _m.rel32=lambda *a,**k:0; _m.rel8=lambda *a,**k:0
  _m.SHA=''; _m.SIZE=0; _m.CALLER=(0,0); _m.FAIL=0; _m.RANGE_FAIL=0
  _m.match=lambda *a,**k:None; _m.disp=lambda *a,**k:0
  _m.canonical_manifest_path=lambda n:None; _m.manifest_path_key=lambda n:n
  sys.modules[_n]=_m
import unittest
import fee_schedule_post_static as m
class Lines(unittest.TestCase):
 def test_no_unicode_breaks(self):
  forged="junk\x0cpc=00000000036e1b90..00000000036e1bff\n"
  self.assertEqual(len(m._evidence_lines(forged)),1)
  self.assertTrue(m._evidence_lines(forged)[0].startswith("junk"))
 def test_plain(self):
  self.assertEqual(m._evidence_lines("a\r\nb\n"),["a","b"])
  self.assertEqual(m._evidence_lines("a\x85b\u2028c"),["a\x85b\u2028c"])
if __name__=="__main__": unittest.main()
