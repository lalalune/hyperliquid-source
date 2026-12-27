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

m=load('indexed_call_loop_115')
class T(unittest.TestCase):
    def test_rebound_mask_refused_before_any_call(self):
        calls=[]
        m.MASK32=0xFFFF
        with self.assertRaises(ValueError):
            m.indexed_call_loop({"count":2},0,0,0,0,lambda *a: calls.append(a))
        self.assertEqual(calls,[])
        del m.MASK32
        with self.assertRaises(ValueError):
            m.indexed_call_loop({"count":2},0,0,0,0,lambda *a: calls.append(a))
        m.MASK32=0xFFFFFFFF
    def test_well_formed_loop_still_works(self):
        calls=[]
        m.indexed_call_loop({"count":3},1,2,3,0x1FF,lambda o,a,b,c,f,i: calls.append((a,b,c,f,i)))
        self.assertEqual(calls,[(1,2,3,0xFF,0),(1,2,3,0xFF,1),(1,2,3,0xFF,2)])

if __name__=='__main__': unittest.main()
