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

m=load('decimal96')
class T(unittest.TestCase):
    def test_negative_limb_is_refused(self):
        with self.assertRaises(ValueError):
            m.limb_relation(0,0,(1<<32)-1,1<<16,((1<<32)-1,1,0))
    def test_ordinary_relation_still_projects(self):
        self.assertEqual(m.limb_relation(5,0,0,0,(0,0,0)),(0,0,5,0))

if __name__=='__main__': unittest.main()
