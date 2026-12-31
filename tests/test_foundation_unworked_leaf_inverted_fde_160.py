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
m=load('foundation_unworked_leaf')
class T(unittest.TestCase):
    def test_inverted_fde_is_not_the_smallest(self):
        with self.assertRaises(ValueError):
            m.smallest_fde([{'start':0x2000,'end':0x2010},{'start':0x3000,'end':0x2f00}])
    def test_smallest_real_fde_still_wins(self):
        self.assertEqual(m.smallest_fde([{'start':0x2000,'end':0x2100},{'start':0x3000,'end':0x3010}])['start'],0x3000)
if __name__=='__main__': unittest.main()
