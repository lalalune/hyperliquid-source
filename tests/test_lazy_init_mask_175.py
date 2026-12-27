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

m=load('lazy_init_callback_115')
class T(unittest.TestCase):
    def test_rebound_refused(self):
        orig=m.MASK64; m.MASK64=0xFF
        try:
            with self.assertRaises(ValueError):
                m.callback({"first":1,"field18":0x100},1)
            with self.assertRaises(ValueError):
                m.callback({"first":0x100,"field18":5},1)
        finally: m.MASK64=orig
    def test_pinned_still_works(self):
        inner={"first":1,"field18":0}; m.callback(inner,1)
        self.assertEqual(inner["field18"],(1<<64)-1)

if __name__=='__main__': unittest.main()
