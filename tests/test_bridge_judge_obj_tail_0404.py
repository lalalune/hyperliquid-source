import importlib.util, pathlib, sys, types, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
cap=types.ModuleType("capture"); cap.engine=types.SimpleNamespace(decode=lambda c,a:({},[])); cap.digest=lambda b,h:""
sys.modules["capture"]=cap
spec=importlib.util.spec_from_file_location("judge", ROOT/"research/work-items/RE-011-i3917-bridge-compiled-instances/judge.py")
j=importlib.util.module_from_spec(spec); spec.loader.exec_module(j)
class Img:
 got={}; plt={}; starts={}
 def section(self,va): return ".rodata"
 def relative(self,va): return None
 def read(self,va,n): return bytes(range(19))+b"\x99"
class T(unittest.TestCase):
 def test_tail_differs(self):
  w=j.Walk(Img(),{}); raw=bytes(range(20))
  self.assertEqual(w.judge(["obj",raw.hex(),[]],0x1000,0x1000,[])[0], j.DIFFERS)
  self.assertEqual(w.judge(["obj",(bytes(range(19))+b"\x99").hex(),[]],0x1000,0x1000,[])[0], j.EQUAL)
if __name__=="__main__": unittest.main()
