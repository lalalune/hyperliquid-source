import importlib.util, pathlib, sys, types, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
for name in ("engine","unwind_compare_115","unwind_registry"):
 m=types.ModuleType(name); sys.modules[name]=m
sys.modules["engine"].need=lambda ok,msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
sys.modules["engine"].sha=lambda b:""
spec=importlib.util.spec_from_file_location("release", ROOT/"research/work-items/RE-011-i3917-bridge-json-release/release.py")
r=importlib.util.module_from_spec(spec); spec.loader.exec_module(r)
class Img:
 got={}; plt={}; starts={}
 def section(self,va): return ".rodata"
 def relative(self,va): return None
 def read(self,va,n): return bytes(range(19))+b"\x99"
class T(unittest.TestCase):
 def test_tail_differs(self):
  judge=r.Judge(Img()); raw=bytes(range(20))
  self.assertEqual(judge.judge(["obj",raw.hex(),[]],0x1000,0x1000)[0], r.DIFFERS)
  self.assertEqual(judge.judge(["obj",(bytes(range(19))+b"\x99").hex(),[]],0x1000,0x1000)[0], r.EQUAL)
if __name__=="__main__": unittest.main()
