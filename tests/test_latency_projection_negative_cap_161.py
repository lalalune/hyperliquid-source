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

m=load('latency_projection_static')
class T(unittest.TestCase):
    def test_negative_cap_is_refused(self):
        p={'divisor':1e9,'cap':-1.0,'second_correction':-1000000000}
        with self.assertRaises(ValueError): m.numeric_projection(p,2,0)
    def test_ordinary_projection_still_caps(self):
        p={'divisor':1e9,'cap':60.0,'second_correction':-1000000000}
        self.assertEqual(m.numeric_projection(p,2,0),{'observer_value':2.0,'record_value':2.0})
if __name__=='__main__': unittest.main()
