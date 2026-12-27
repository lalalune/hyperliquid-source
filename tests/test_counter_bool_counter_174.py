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

m=load('counter_refresh_50030_115')
class T(unittest.TestCase):
    def test_bool_refused(self):
        with self.assertRaises(ValueError):
            m.refresh(True,1,0,0,0,0,5)
        with self.assertRaises(ValueError):
            m.refresh("x",1,0,0,0,0,5)
    def test_well_formed_still_works(self):
        counter,exit_,ops=m.refresh(10,1,0,0,3,0,5)
        self.assertEqual((counter,exit_),(2,"return"))
        self.assertEqual(m.refresh(None,0,0,0,0,0,5)[:2],(None,"return"))

if __name__=='__main__': unittest.main()
