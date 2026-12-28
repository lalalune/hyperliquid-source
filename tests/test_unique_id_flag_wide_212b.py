import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('unique_id_external115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(ValueError): m.decode_unique_id_bytes(bytes(16),256)
  with self.assertRaises(ValueError): m.encode_unique_id_bytes(1,2,3,256)
 def test_ok(self):
  self.assertEqual(len(m.encode_unique_id_bytes(1,2,3,0)),16)
  data=m.encode_unique_id_bytes(1,2,3,1); self.assertEqual(len(data),24)
  self.assertEqual(m.decode_unique_id_bytes(data,1),(True,(1,2,3),''))
if __name__=='__main__': unittest.main()
