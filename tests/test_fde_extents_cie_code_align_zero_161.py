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

m=load('fde_extents')
def cie(code_align):
    return bytes([1])+b'zR\0'+bytes([code_align,0x78,16,1,0x1b])
class T(unittest.TestCase):
    def test_zero_code_align_is_refused(self):
        data=cie(0)
        with self.assertRaises(ValueError): m.parse_cie(data,0,0,len(data),0x1000,0)
    def test_unit_code_align_still_parses(self):
        data=cie(1)
        self.assertEqual(m.parse_cie(data,0,0,len(data),0x1000,0)['code_align'],1)
if __name__=='__main__': unittest.main()
