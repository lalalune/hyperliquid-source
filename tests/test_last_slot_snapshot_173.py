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

m=load('last_slot_scan_52bb0_115')
class T(unittest.TestCase):
    def test_fallback_mutation_does_not_change_table(self):
        entries=[(0,0),(0,8),(0,0)]
        def first(idx):
            entries.clear(); return 5
        result,events=m.last_slot_scan(3,entries,first,lambda c:5)
        self.assertEqual(result,2)
    def test_well_formed_still_works(self):
        result,events=m.last_slot_scan(2,[(0,0),(0,16)],lambda i:0,lambda c:1)
        self.assertEqual(result,2); self.assertEqual(events[0][0],"entry_call")

if __name__=='__main__': unittest.main()
