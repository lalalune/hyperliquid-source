import sys,unittest
from pathlib import Path
import importlib,importlib.util,os
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('list_tree_teardown_115')
class T(unittest.TestCase):
 def test_bad(self):
  nodes={(1<<64)+1:{'next':0,'child':0}}
  self.assertEqual(m.destroy_list(1,nodes),[(1,0x30)])
 def test_ok(self):
  nodes={1:{'next':2,'child':0},2:{'next':0,'child':0}}
  self.assertEqual(m.destroy_list(1,nodes),[(1,0x30),(2,0x30)])
  with self.assertRaises(ValueError):
   m.destroy_list(1,{1:{'next':0,'child':0},(1<<64)+1:{'next':0,'child':0}})
