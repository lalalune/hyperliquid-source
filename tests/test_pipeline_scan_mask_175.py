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

m=load('pipeline_dispatch_115')
class T(unittest.TestCase):
    def test_scan_rebind_refused(self):
        def scan(obj): m.MASK64=0xFF
        try:
            with self.assertRaises(ValueError):
                m.dispatch({0x10:0},"a",1,scan,lambda *a: a)
        finally: m.MASK64=(1<<64)-1
    def test_ordinary_still_works(self):
        out=m.dispatch({0x10:0},"a",0,None,lambda obj,d,arg2,arg:(d,arg2,arg))
        self.assertEqual(out,(0x40,0x368,"a"))

if __name__=='__main__': unittest.main()
