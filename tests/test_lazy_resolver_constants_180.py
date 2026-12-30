import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('lazy_resolver_115')
def run():
 owner=m.fresh_owner(1)
 chain={1:{"slot24":lambda nid,out:out.update(value=7),"next":None}}
 return m.resolve(owner,chain),owner["cb8"]
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("SENTINEL",0xFF),("INLINE_LEVELS",0),("CANONICAL",0x1234)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):run()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):self.assertEqual(run(),((True,[]),7))

if __name__=='__main__':unittest.main()
