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
import fee_schedule_gate_static as m
class Lines(unittest.TestCase):
 def test_forged_row(self):
  asm="junk\x0c 1000:\t90 \t\tnop\n 1001:\tc3 \t\tret\n"
  succ,text,indirect=m.native_cfg(asm,0x1000,0x1002)
  self.assertNotIn(0x1000,text)
  self.assertIn(0x1001,text)
 def test_plain(self):
  self.assertEqual(m._evidence_lines("a\r\nb\n"),["a","b"])
  self.assertEqual(m._evidence_lines("a\x85b\u2028c"),["a\x85b\u2028c"])
if __name__=="__main__": unittest.main()
