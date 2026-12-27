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
class Evil:
    def __repr__(self): raise RuntimeError("repr exploded")
class T(unittest.TestCase):
    def test_refusal_does_not_render_value(self):
        with self.assertRaises(ValueError):
            m.lazy_init({"inner":{"first":1,"field18":10},"flag10":Evil(),"cb_arg":1})
    def test_ordinary_lazy_init_still_runs(self):
        h={"inner":{"first":1,"field18":10},"flag10":0,"cb_arg":3}
        m.lazy_init(h); self.assertEqual(h["flag10"],1); self.assertEqual(h["inner"]["field18"],7)

if __name__=='__main__': unittest.main()
