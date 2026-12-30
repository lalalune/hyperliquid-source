import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('keyed_lookup_finalize_52660_115')
def run():
 node=m.Node(m.Key(m.TreeNode(5)));hooks=m.RecordingHooks()
 return m.finalize_6c680(node,0,10,hooks),node.fields
class T(unittest.TestCase):
 def test_rebound_refused(self):
  for name,bad in [("FLAG_OFFSET",0x99),("OUT1_OFFSET",0x99),("MASK64",0xFF)]:
   orig=getattr(m,name);setattr(m,name,bad)
   try:
    with self.assertRaises(ValueError):run()
   finally:setattr(m,name,orig)
 def test_pinned_still_works(self):self.assertEqual(run(),(1,{0x08:5,0x60:1}))

if __name__=='__main__':unittest.main()
