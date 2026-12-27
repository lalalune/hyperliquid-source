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

m=load('options_string_parser_115')
class T(unittest.TestCase):
    def test_rebound_space_is_refused(self):
        m.SPACE="x"
        with self.assertRaises(ValueError): m.trim(" x ")
        with self.assertRaises(ValueError): m.parse("a=1")
        m.SPACE=" \t\n\v\f\r"
    def test_well_formed_parse_still_works(self):
        self.assertEqual(m.trim("  a  "),"a")
        self.assertEqual(m.parse("a=1;b=2"),(0,"",{"a":"1","b":"2"}))

if __name__=='__main__': unittest.main()
