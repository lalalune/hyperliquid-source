import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
import unittest
m=load('byte_progress')
class T(unittest.TestCase):
    def test_over_whole_fraction_is_refused(self):
        with self.assertRaises(ValueError): m.fraction(3,2)
        with self.assertRaises(ValueError): m.fraction(-1,2)
    def test_ordinary_fraction_still_renders(self):
        self.assertEqual(m.fraction(1,4),'1/4 (25.00%)')
        self.assertEqual(m.fraction(0,0),'Unmeasured')

if __name__=='__main__': unittest.main()
