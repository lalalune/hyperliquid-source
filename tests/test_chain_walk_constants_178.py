import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('chain_walk_51ea0_115')
def call():
 dest=bytearray(b"\x01"*16);ev=[]
 r=m.chain_walk(dest,{"field_0x418":0,"field_0x420":0},0,lambda a,b:None,lambda a,b:None,lambda *a:None,ev)
 return r,dest,ev
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("MASK64",0xFF),("MAX_NODES",1),("GATE_OFFSETS",(0,))]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):call()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  r,dest,ev=call();self.assertEqual(r,"returned");self.assertEqual(dest[0],0);self.assertEqual(len(ev),1)

if __name__=='__main__':unittest.main()
