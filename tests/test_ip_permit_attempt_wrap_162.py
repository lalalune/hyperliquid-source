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

m=load('ip_permit_state_static')
class T(unittest.TestCase):
    def test_wrapping_update_is_refused(self):
        p={'closed_mask':1,'threshold':2,'delta':-128}
        with self.assertRaises(ValueError): m.attempt_projection(p,2)
    def test_ordinary_update_still_projects(self):
        p={'closed_mask':1,'threshold':2,'delta':-2}
        self.assertEqual(m.attempt_projection(p,4),('eligible',2))
if __name__=='__main__': unittest.main()
