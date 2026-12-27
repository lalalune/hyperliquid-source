import importlib.util, os, struct, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
tmp=Path(tempfile.mkdtemp()); stub=tmp/"research/work-items/RE-001-abi-frames-38d3880"
stub.mkdir(parents=True)
(stub/"verify.py").write_text(
 "import types\n"
 "def require(v,m):\n"
 " if not v: raise ValueError(m)\n"
 "m=types.SimpleNamespace()\ntrees=types.SimpleNamespace()\n"
 "digest=lambda b:'0'*64\ncompare=lambda *a:{}\n")
cwd=os.getcwd(); os.chdir(tmp)
try:
 spec=importlib.util.spec_from_file_location("abi_error_census",ROOT/"research/work-items/RE-001-abi-error-3897e00/census.py")
 mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
finally: os.chdir(cwd)
mod.ROOT=ROOT
class T(unittest.TestCase):
 def row(self,qualified=True):
  return [dict(start=mod.START,end=mod.START+mod.SIZE,relocations=[{}]*33,
   comparison=dict(relocation_qualified=qualified),source_body_sha256="a"*64,
   target_hash="b"*64,symbol="s")]
 def test_build_delta_exact(self):
  out=mod.build_delta(self.row(),"a"*64,"c"*64)
  self.assertEqual(out["windows"][0]["start"],mod.START)
  with self.assertRaises(ValueError): mod.build_delta(self.row(1),"a"*64,"c"*64)
  with self.assertRaises(ValueError): mod.build_delta(self.row(),"zz","c"*64)
 def test_location_bound(self):
  path=b"/src/utils.rs"
  class Im:
   relative={0x1000:0x2000}
   def read(self,a,n):
    return struct.pack("<QII",10**9,28,5) if n==16 else path
  with self.assertRaises(ValueError): mod.location(Im(),0x1000,"utils.rs",28,5)
  with self.assertRaises(ValueError): mod.location(Im(),0x1000,"utils.rs",28.0,5)
if __name__=="__main__": unittest.main()
