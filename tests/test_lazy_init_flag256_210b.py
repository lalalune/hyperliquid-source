import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('lazy_init_callback_115')
class T(unittest.TestCase):
 def test_bad(self):
  h={'inner':{'first':1,'field20':0,'field18':10},'cb_arg':3,'flag10':256}
  with self.assertRaises(ValueError): m.lazy_init(h)
  self.assertEqual(h['inner']['field18'],10)
 def test_ok(self):
  h={'inner':{'first':1,'field20':0,'field18':10},'cb_arg':3,'flag10':0}
  m.lazy_init(h); self.assertEqual((h['inner']['field18'],h['flag10']),(7,1))
if __name__=='__main__': unittest.main()
