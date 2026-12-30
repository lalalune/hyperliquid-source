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
m=load('gnu_binutils')
class T(unittest.TestCase):
    def test_vertical_tab_does_not_end_banner(self):
        self.assertIsNone(m.validated_banner('objdump','GNU objdump (GNU Binutils) 2.44\x0bnot-gnu\n'))
    def test_canonical_banner_still_validates(self):
        self.assertEqual(m.validated_banner('objdump','GNU objdump (GNU Binutils) 2.44\r\nCopyright\n'),'GNU objdump (GNU Binutils) 2.44')

if __name__=='__main__': unittest.main()
