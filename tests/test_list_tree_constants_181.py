import importlib,importlib.util,os,sys
from pathlib import Path
def load(name):
 root=Path(__file__).resolve().parents[1];override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest

m=load('list_tree_copy_115')
def run():
 nodes={0x100:{"w0":1,"tail":b"x"*16,"next":0,"child":0}}
 return m.copy_list(0x100,nodes,0x50,lambda:0x200)
class T(unittest.TestCase):
 def test_rebound_refused(self):
  orig=m.MASK64;m.MASK64=0xFF
  try:
   with self.assertRaises(ValueError):run()
  finally:m.MASK64=orig
  orig=m._check_source;m._check_source=lambda n,a:(9,b"y"*16,0,0)
  try:
   with self.assertRaises(ValueError):run()
  finally:m._check_source=orig
 def test_pinned_still_works(self):
  head,copies=run();self.assertEqual(head,0x200);self.assertEqual(copies[0x200]["prev"],0x50)

if __name__=='__main__':unittest.main()
