import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('decimal_amount_scaler_115')
class T(unittest.TestCase):
 def test_bad(self):
  with self.assertRaises(m.cpu.ToolError): m.spec_scaler(0,0,15,0,256,0)
  with self.assertRaises(m.cpu.ToolError): m.spec_scaler(0,0,15,0,0,256)
 def test_ok(self):
  self.assertEqual(m.spec_scaler(0,0,15,0,2,0),(('ok',15),0))
  self.assertEqual(m.spec_scaler(0,0,15,0,0,1),(('ok',150),0))
if __name__=='__main__': unittest.main()
