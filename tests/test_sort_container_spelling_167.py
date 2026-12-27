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

m=load('sort_pipeline_53470_115')
class T(unittest.TestCase):
    def test_bytes_elements_are_refused(self):
        with self.assertRaises(ValueError): m.SsoList(b"\x03\x01\x02")
        with self.assertRaises(ValueError): m.SsoList({3:None,1:None})
    def test_list_elements_still_sort(self):
        c=m.SsoList([3,1,2])
        self.assertTrue(m.sort_entry(c,0,lambda v:v,lambda a,b:0))
        self.assertEqual(c.data,[1,2,3])

if __name__=='__main__': unittest.main()
