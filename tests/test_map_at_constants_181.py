import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('map_at_lookup_520d0_115')
def run():
 head=m.Node(kind=0,alt=m.Node(kind=2,field=7))
 return m.map_at_lookup(0,0,head,lambda tag,field:m.Temp(0,dword=field,word=2,qword=9),lambda o,t:None,lambda p:None)
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("SENTINEL",m.Node(kind=None)),("MASK64",0xFF)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):run()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):
  out,events=run();self.assertEqual((out.dword,out.word,out.qword),(7,2,9));self.assertEqual(events,[("build",2,7)])

if __name__=='__main__':unittest.main()
