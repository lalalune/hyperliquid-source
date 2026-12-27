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

m=load('compaction_dump_66e0_115')
class T(unittest.TestCase):
    def test_non_qword_refused(self):
        for bad in (True,1.5,-1,1<<64):
            with self.assertRaises(ValueError): m.div100(bad)
            with self.assertRaises(ValueError): m.digit_count(bad)
    def test_well_formed_still_works(self):
        self.assertEqual(m.div100(12345),(123,45))
        self.assertEqual(m.digit_count(1000),4)
        self.assertEqual(m.to_decimal(12345),"12345")

if __name__=='__main__': unittest.main()
