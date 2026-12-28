import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('dex_registry_container_writers_115')
class T(unittest.TestCase):
    def test_bad(self):
        vec=m.Vec(0,b'')
        log=[]
        with self.assertRaises(TypeError):
            m.m_push(vec,'abc',log)
        self.assertEqual(vec.cap,0)
        self.assertEqual(bytes(vec.buf),b'')
        self.assertEqual(log,[])
    def test_ok(self):
        vec=m.Vec(0,b'')
        log=[]
        m.m_push(vec,b'abc',log)
        self.assertEqual(bytes(vec.buf),b'abc')
        self.assertEqual(vec.cap,8)
        self.assertEqual(log,[('alloc',8)])
