import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('cache_readback_static')
class T(unittest.TestCase):
    def test_bad(self):
        tr=m.Tracker((0x1000,0x2000)); bits=[1]
        tr.note(0x1000,'load',None,bits=bits); bits.append(2)
        self.assertEqual(tr.events[0]['bits'],[1])
        tr.note(0x1000,'load',None,bits=[1])
        self.assertEqual(len(tr.events),1)
    def test_ok(self):
        tr=m.Tracker((0x1000,0x2000))
        tr.note(0x1000,'load',None,bits=[1,3])
        tr.note(0x1000,'load',None,bits=[1,3])
        self.assertEqual(len(tr.events),1)
        self.assertEqual(tr.events[0]['bits'],[1,3])
