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

m=load('gossip_rpc_request')
class T(unittest.TestCase):
    def test_value_past_width_is_refused(self):
        with self.assertRaises(ValueError): m.forms(1<<32,32)
    def test_ordinary_forms_still_spell(self):
        self.assertEqual(m.forms(251,32),[b'\xfb\xfb\x00',b'\xfc\xfb\x00\x00\x00'])

if __name__=='__main__': unittest.main()
