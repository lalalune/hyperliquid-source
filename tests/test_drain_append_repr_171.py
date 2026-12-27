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

m=load('drain_append_527a0_115')
class Evil:
    def __repr__(self): raise RuntimeError("repr boom")
class T(unittest.TestCase):
    def test_repr_raising_value_refuses_with_valueerror(self):
        with self.assertRaises(ValueError): m.map_growth_slots(Evil())
        with self.assertRaises(ValueError): m.map_growth_slots(1.5)
    def test_well_formed_growth_still_works(self):
        self.assertEqual(m.map_growth_slots(0),3)
        self.assertEqual(m.map_growth_slots(1),4)

if __name__=='__main__': unittest.main()
