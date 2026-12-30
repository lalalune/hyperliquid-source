import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('instrumented_acquire_6ca40_115')
def run():
 times=iter([10,25])
 obj={"ctx":{"byte":5},"flag_nonzero":True,"type_code":0x34}
 hooks={"counter":[0x100],"tls_byte":0,"global_nonzero":False,"now":lambda:next(times)}
 return m.acquire(obj,hooks)
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("PERF_BYTE_LIMIT",99),("TIMER_TYPE",0x99),("MASK64",0xFF)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):run()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  r=run();self.assertEqual(r["events"],["prologue","begin","now","lock","now","observe"]);self.assertEqual(r["counter"],0x100)

if __name__=='__main__':unittest.main()
