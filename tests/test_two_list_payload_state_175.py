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

m=load('two_list_aggregate_115')
class Lying(dict):
    def __contains__(self,key): return True
    def __getitem__(self,key): return 999
class T(unittest.TestCase):
    def test_lying_state_refused(self):
        p=m.Payload(1,2,3); p.__dict__=Lying()
        with self.assertRaises(ValueError): m.element_terms(p)
    def test_well_formed_still_works(self):
        self.assertEqual(m.element_terms(m.Payload(1,2,3)),6)
        self.assertEqual(m.aggregate([m.Payload(1,2,3)],[]),6)

if __name__=='__main__': unittest.main()
