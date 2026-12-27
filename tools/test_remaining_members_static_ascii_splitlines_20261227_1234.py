import importlib.util,sys,types,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
class _Dyn(types.ModuleType):
 __path__=[]
 def __getattr__(self,k): return type(k,(),{})
for _n in ['artifacts', 'elf_index', 'fde_extents', 'foundation_millis']:
 try: _f=importlib.util.find_spec(_n)
 except ModuleNotFoundError: _f=None
 if _f is None:
  _m=_Dyn(_n); _m.ROOT=Path('.'); _m.check=lambda c,m:None; _m.manifest_item=lambda *a,**k:{}
  _m.sections=lambda data:[]; _m.unwind_index=lambda data:([],[]); _m.eh_frame_records=lambda data,secs=None:([],[])
  _m.uleb=lambda *a,**k:(0,0); _m.fde_extents=lambda *a,**k:[]; _m.decode_export=lambda *a,**k:None
  _m.PACKET=Path('.'); _m.SHA=''; _m.SHA256=''
  sys.modules[_n]=_m
import remaining_members_static as m
class Lines(unittest.TestCase):
 def test_no_unicode_breaks(self):
  self.assertEqual(m._evidence_lines("a\x0cb\nc\x85d\u2028e"),["a\x0cb","c\x85d\u2028e"])
  self.assertEqual(m._evidence_lines(b"a\x0cb\nc\x85d"),[b"a\x0cb",b"c\x85d"])
 def test_plain(self):
  self.assertEqual(m._evidence_lines("a\nb\n"),["a","b",""])

if __name__=="__main__": unittest.main()
