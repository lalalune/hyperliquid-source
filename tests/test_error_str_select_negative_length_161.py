import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
import unittest

m=load('error_str_select_static')
def spec(base):
    return {'parameters':{'length_factor':3,'xor_immediate':1,'length_base':base,'zero_pointer':0x1000,'nonzero_pointer':0x2000}}
class T(unittest.TestCase):
    def test_negative_length_is_refused(self):
        with self.assertRaises(ValueError): m.model(spec(-20),0)
    def test_ordinary_lengths_still_select(self):
        self.assertEqual(m.model(spec(14),0),(0x1000,17))
        self.assertEqual(m.model(spec(14),1),(0x2000,14))
if __name__=='__main__': unittest.main()
