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

m=load('decimal_index_group_ratio_115')
class T(unittest.TestCase):
    def test_rebound_refused(self):
        for name,bad,call in [("OVERFLOW_THRESHOLD",1<<70,lambda: m.parse_decimal_u64(b"18446744073709551616")),
                              ("U64_MAX",0xFF,lambda: m.group_ratio([(1,1,1)]))]:
            orig=getattr(m,name); setattr(m,name,bad)
            try:
                with self.assertRaises(ValueError): call()
            finally: setattr(m,name,orig)
    def test_pinned_still_works(self):
        self.assertEqual(m.parse_decimal_u64(b"18446744073709551615"),(True,(1<<64)-1,b""))
        self.assertEqual(m.group_ratio([(2,1,1)]),1.0)

if __name__=='__main__': unittest.main()
