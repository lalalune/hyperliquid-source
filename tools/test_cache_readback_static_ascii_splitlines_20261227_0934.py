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
import tempfile,unittest
from pathlib import Path
import cache_readback_static as m
class Lines(unittest.TestCase):
 def test_forged_fde(self):
  forged="junk\x0c0000000000000010 0000000000000020 0000000000000030 FDE cie=0000000000000040 pc=0000000000001000..0000000000001010\n"
  m.subprocess.check_output=lambda *a,**k:forged
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"snap"; p.write_bytes(b"x")
   with self.assertRaisesRegex(ValueError,"malformed FDE"): m.readelf_frames(p)
 def test_plain(self):
  self.assertEqual(m._evidence_lines("a\r\nb\n"),["a","b"])
  self.assertEqual(m._evidence_lines("a\x0cb\nc\x85d"),["a\x0cb","c\x85d"])
  self.assertEqual(m._evidence_lines("a\nb\n",keepends=True),["a\n","b\n"])
if __name__=="__main__": unittest.main()
