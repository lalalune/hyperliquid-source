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

m=load('deaccum_leaf_115')
class T(unittest.TestCase):
    def test_rebound_mask_refused_counters_untouched(self):
        base={"fb0":10,"fb8":20,"fc0":3}; el={"b5":1,"80":1,"88":2}
        m.MASK64=0xFF
        try:
            with self.assertRaises(ValueError): m.deaccumulate(base,el)
        finally: m.MASK64=(1<<64)-1
        self.assertEqual(base,{"fb0":10,"fb8":20,"fc0":3})
    def test_well_formed_still_works(self):
        base={"fb0":10,"fb8":20,"fc0":3}; el={"b5":1,"80":1,"88":2}
        self.assertTrue(m.deaccumulate(base,el))
        self.assertEqual(base,{"fb0":11,"fb8":18,"fc0":2})
        self.assertFalse(m.deaccumulate(base,{"b5":0}))

if __name__=='__main__': unittest.main()
