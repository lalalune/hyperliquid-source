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

m=load('latency_projection_static')
class T(unittest.TestCase):
    def test_corrected_n_past_i32_is_refused(self):
        with self.assertRaises(ValueError):
            m.corrected_pair(-1,(1<<31)-1,correction=1)
    def test_ordinary_correction_still_applies(self):
        self.assertEqual(m.corrected_pair(-1,5,correction=-2),(0,3))

if __name__=='__main__': unittest.main()
