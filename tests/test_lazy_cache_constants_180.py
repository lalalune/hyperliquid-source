import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('lazy_cache_adapter_548a0_115')
def run():
 holder=m.Holder(7);out=m.Out("o");events=[];y=[9]
 m.adapter(out,holder,b"k"*32,y,None,events);return events,holder.cache.present,y
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad,call in [("RECORD_SIZE",0x99,run),("KEY_SIZE",3,lambda:m.CacheSlot()),("MASK64",0xFF,run)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):call()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  events,present,y=run();self.assertIn(("alloc",0x30),events);self.assertEqual((present,y),(1,[0]))

if __name__=='__main__':unittest.main()
