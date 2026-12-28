import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
m=load('hl_quantities_ring_map_115')
class T(unittest.TestCase):
    def test_bad(self):
        rows=[(1,10,11),(3,30,31)]
        out=m.remove_model(4,rows,0,2,2)
        self.assertIsNone(out[0])
        out[1].append((9,90,91))
        self.assertEqual(rows,[(1,10,11),(3,30,31)])
    def test_ok(self):
        rows=[(1,10,11),(3,30,31)]
        out=m.remove_model(4,rows,0,2,1)
        self.assertEqual(out[0],(10,11))
        self.assertEqual(out[3],1)
        self.assertEqual(rows,[(1,10,11),(3,30,31)])
