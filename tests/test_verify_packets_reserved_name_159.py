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

m = load('verify_packets')
class T(unittest.TestCase):
    def test_windows_reserved_device_name_is_refused(self):
        with self.assertRaises(ValueError):
            m.entry_key('pkt/CON.txt')
    def test_plain_entry_still_keys(self):
        self.assertEqual(m.entry_key('pkt/a.txt'), 'pkt/a.txt')
if __name__ == '__main__': unittest.main()
