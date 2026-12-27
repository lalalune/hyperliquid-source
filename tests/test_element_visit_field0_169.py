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

m=load('element_visit_reset_115')
class T(unittest.TestCase):
    def test_callback_rewrite_of_field0_is_reset(self):
        obj={0x00:7,0x08:0x1000,0x10:0x1180}
        visited=m.element_visit_reset(obj,lambda p: obj.__setitem__(0x00,99))
        self.assertEqual(visited,[0x1000]); self.assertEqual(obj[0x00],0)
        self.assertEqual(obj[0x10],0x1000)
    def test_ordinary_visit_still_resets(self):
        obj={0x00:7,0x08:0x1000,0x10:0x1000}
        self.assertEqual(m.element_visit_reset(obj,lambda p: None),[])
        self.assertEqual(obj[0x00],0)

if __name__=='__main__': unittest.main()
