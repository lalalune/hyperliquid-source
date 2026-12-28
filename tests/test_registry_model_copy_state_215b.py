import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('transport_registry_map_115')
class T(unittest.TestCase):
    def test_bad(self):
        model=m.Model({4096:b'abc'})
        model.events.append(('alloc',8,4096))
        model.fixups=3
        c=model.copy()
        self.assertEqual(c.events,[('alloc',8,4096)])
        self.assertEqual(c.fixups,3)
        c.events.append(('free',4096))
        c.strings[8192]=b'x'
        self.assertEqual(model.events,[('alloc',8,4096)])
        self.assertNotIn(8192,model.strings)
    def test_ok(self):
        model=m.Model({4096:b'abc'})
        model.slots[0]=(4096,3,1,0,0,0)
        c=model.copy()
        c.slots[1]=(4096,3,2,0,0,0)
        c.ctrl[0]=1
        self.assertNotIn(1,model.slots)
        self.assertNotEqual(model.ctrl[0],1)
