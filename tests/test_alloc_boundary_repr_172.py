import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    override = os.environ.get('MODULE_PATH')
    if override:
        sys.path.insert(0, str(Path(override).parent))
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    sys.path.insert(0, str(root/'tools'))
    return importlib.import_module(name)
import unittest

m=load('alloc_boundary_63650_115')
class Evil:
    def __repr__(self): raise RuntimeError("repr boom")
class T(unittest.TestCase):
    def test_repr_raising_values_refuse_with_valueerror(self):
        with self.assertRaises(ValueError): m.alloc_boundary(Evil(),0,1,8,8,lambda k,a:0x1000)
        with self.assertRaises(ValueError): m.alloc_boundary(0,0,1,8,8,Evil())
    def test_well_formed_still_works(self):
        out,calls=m.alloc_boundary(0,0,2,8,8,lambda k,a:0x1000)
        self.assertEqual(calls,[("alloc",(16,))]); self.assertEqual(len(out),24)

if __name__=='__main__': unittest.main()
