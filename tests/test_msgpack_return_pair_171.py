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

m=load('msgpack_write_str_cf5d0_115')
class T(unittest.TestCase):
    def test_rebound_return_pair_is_refused_before_append(self):
        buf=m.Buffer(16)
        m.RETURN_PAIR=(9,9)
        with self.assertRaises(ValueError): m.write_str(buf,b"hi",m.pinned_growth(buf))
        self.assertEqual(buf.length,0)
        del m.RETURN_PAIR
        with self.assertRaises(ValueError): m.write_str(buf,b"hi",m.pinned_growth(buf))
        m.RETURN_PAIR=(2,0)
    def test_well_formed_write_still_works(self):
        buf=m.Buffer(16)
        self.assertEqual(m.write_str(buf,b"hi",m.pinned_growth(buf)),(2,0))
        self.assertEqual(buf.bytes(),b"\xa2hi")

if __name__=='__main__': unittest.main()
