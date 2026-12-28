import importlib,importlib.util,os,sys,unittest
from pathlib import Path
def load(name):
 override=os.environ.get('MODULE_PATH')
 if override:
  sys.path.insert(0,str(Path(override).parent));spec=importlib.util.spec_from_file_location(name,override);mod=importlib.util.module_from_spec(spec);sys.modules[name]=mod;spec.loader.exec_module(mod);return mod
 root=Path(__file__).resolve().parents[1];sys.path.insert(0,str(root/'tools'));return importlib.import_module(name)
import unittest
m = load('teardown_pair_115')
class T(unittest.TestCase):
    def test_bad(self):
        deletes = []
        first = {0x00: 0x1000, 0x10: 0x1010}
        middle = {0x00: 1}
        third = {0x00: 0x2000, 0x10: 0x2020}
        with self.assertRaises(ValueError):
            m.cleanup_sequence(first, middle, third, deletes)
        self.assertEqual(deletes, [])
    def test_ok(self):
        deletes = []
        middle = {0x00: 9, 0x190: 0x3000, 0x198: 0x3010}
        m.cleanup_sequence({0x00: 0x1000, 0x10: 0x1010}, middle,
                           {0x00: 0x2000, 0x10: 0x2020}, deletes)
        self.assertEqual(deletes, [(0x1000, 0x10), (0x2000, 0x20)])
        self.assertEqual(middle, {0x00: 0, 0x190: 0x3000, 0x198: 0x3000})
