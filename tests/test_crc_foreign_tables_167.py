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

m=load('crc32c_extend115')
class T(unittest.TestCase):
    def test_zero_tables_are_refused(self):
        zero={n:[0]*256 for n in ("T0","T1","T2","T3")}
        with self.assertRaises(ValueError): m.crc32c_extend(0,b"abcd",zero)
    def test_pinned_tables_still_extend(self):
        tables=m.generated_tables()
        self.assertEqual(m.crc32c_extend(0,b"123456789",tables),m.crc32c_bitwise(0,b"123456789"))
        self.assertEqual(m.crc32c_extend(7,b"",tables),7)

if __name__=='__main__': unittest.main()
