import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('decimal_index_group_ratio_115')
G=[[(2,3,1)],[(4,6,2)]]
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.indexed_group_ratio(b'1',(1<<32)+1,G)
  with self.assertRaises(ValueError): m.to_i32(1<<32)
 def test_ok(self):
  self.assertEqual(m.format_result(b'1',2,G),'2.000000')
  self.assertEqual(m.to_i32(-1),-1); self.assertEqual(m.to_i32(0xFFFFFFFF),-1)
if __name__=='__main__': unittest.main()
