import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('objectregistry_second_mutex_115')
class T(unittest.TestCase):
    def test_bad(self):
        reg=m.Registry(m.Memory(),0x1000000)
        with self.assertRaises(m.MutexError):
            reg.add_library('AddLibrary','encryption','enc-library')
        self.assertEqual(reg.names,[]); self.assertEqual(reg.libraries,[])
    def test_ok(self):
        reg=m.Registry(m.Memory(),0x1000000); reg.ctor()
        reg.add_library('AddLibrary','encryption','enc-library')
        self.assertEqual(reg.names,['encryption']); self.assertEqual(reg.libraries,['enc-library'])
