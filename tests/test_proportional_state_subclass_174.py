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

m=load('proportional_share_115')
class Lying(dict):
    def __contains__(self,key): return True
class T(unittest.TestCase):
    def test_lying_state_refused(self):
        obj=m.ShareObject(10,20,0,0,[])
        obj.__dict__=Lying()
        with self.assertRaises(ValueError): m.proportional_share(obj)
    def test_well_formed_still_works(self):
        self.assertEqual(m.proportional_share(m.ShareObject(10,20,0,0,[])),20)
        self.assertEqual(m.proportional_share(m.ShareObject(0,20,0,0,[])),0)

if __name__=='__main__': unittest.main()
