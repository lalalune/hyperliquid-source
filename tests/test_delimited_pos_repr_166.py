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

m=load('delimited_key_parse_eb60_115')
class Evil:
    def __repr__(self): raise RuntimeError("boom")
class T(unittest.TestCase):
    def test_raising_repr_pos_still_refuses(self):
        with self.assertRaises(ValueError):
            m._extract_suffix("abc",Evil())
    def test_ordinary_suffix_still_extracts(self):
        self.assertEqual(m._extract_suffix("abc",1),"bc")
        self.assertEqual(m.parse_delimited_key("7#key",0),(7,"key"))

if __name__=='__main__': unittest.main()
