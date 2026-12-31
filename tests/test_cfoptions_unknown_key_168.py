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

m=load('cfoptions_maps_115')
class T(unittest.TestCase):
    def test_unknown_key_is_refused_not_dropped(self):
        with self.assertRaises(ValueError):
            m.serialize_section("CompressionOptions",{"window_bits":15,"window_bit":15})
    def test_known_key_still_serializes(self):
        self.assertIn("window_bits=15",m.serialize_section("CompressionOptions",{"window_bits":15}))

if __name__=='__main__': unittest.main()
