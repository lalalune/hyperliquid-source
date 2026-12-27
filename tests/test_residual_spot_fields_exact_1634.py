import importlib.util, os, runpy, sys, types, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
cap=types.ModuleType("capstone")
class _Cs:
 def __init__(self,*a): self.detail=False
cap.Cs=_Cs; cap.CS_ARCH_X86=3; cap.CS_MODE_64=3
sys.modules["capstone"]=cap
for name,attrs in [("byte_progress",dict(compare=lambda *a:{})),
                   ("unwind_compare_115",dict(Image=object,TARGET_NAMES=())),
                   ("vaults_registry_i3925",dict(load=lambda:{"windows":[]},upsert_windows=lambda *a,**k:None))]:
 m=types.ModuleType(name)
 for k,v in attrs.items(): setattr(m,k,v)
 sys.modules[name]=m
orig=runpy.run_path
runpy.run_path=lambda p: dict(sha=lambda b:"0"*64,reader=types.SimpleNamespace(SHA="0"*64),fields=lambda o:[],frame=lambda *a:{})
cwd=os.getcwd(); os.chdir(ROOT)
try:
 spec=importlib.util.spec_from_file_location("residual_check",ROOT/"research/work-items/RE-001-node115-residual-spot-fields/check.py")
 mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
finally:
 os.chdir(cwd); runpy.run_path=orig
class T(unittest.TestCase):
 def test_body_exact(self):
  t=types.SimpleNamespace(fde={0x1000:0x1010},read=lambda a,n:bytes(n))
  self.assertEqual(mod.body(t,0x1000),bytes(16))
  for a in [0x2000,True,4096.0]:
   with self.assertRaises(AssertionError): mod.body(t,a)
 def test_register_exact(self):
  files={Path("research/work-items/RE-001-node115-residual-spot-fields/bodies.bin"):b"x",
         Path("research/work-items/RE-001-node115-residual-spot-fields/comparison.json"):b"y"}
  rec=dict(start=0x293e980,end=0x293e990,source_offset=0,source_body_sha256="a"*64,
           target_body_sha256="b"*64,relocations=[])
  mod.register(dict(records=[rec]),files)
  with self.assertRaises(AssertionError): mod.register(dict(records=[rec,rec]),files)
  with self.assertRaises(AssertionError):
   mod.register(dict(records=[dict(rec,end=rec["start"])]),files)
if __name__=="__main__": unittest.main()
