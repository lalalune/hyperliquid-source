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
import hashlib,tempfile,unittest
from pathlib import Path
import evidence_exports as m
class Lines(unittest.TestCase):
 def test_cr_only_manifest(self):
  with tempfile.TemporaryDirectory() as d:
   root=Path(d); rows=[]
   for name in ("a.txt","b.txt"):
    (root/name).write_bytes(name.encode())
    rows.append(hashlib.sha256(name.encode()).hexdigest()+"  "+name)
   (root/"MANIFEST.sha256").write_bytes(("\r".join(rows)+"\r").encode())
   with self.assertRaisesRegex(ValueError,"malformed|not a file"): m.comparable_export(root/"MANIFEST.sha256")
 def test_plain(self):
  self.assertEqual(m._evidence_lines("a\r\nb\n"),["a","b"])
  self.assertEqual(m._evidence_lines("a\x85b"),["a\x85b"])
if __name__=="__main__": unittest.main()
