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

m=load('begin_block_cursor_115')
class T(unittest.TestCase):
    def test_deep_refused(self):
        v=1
        for _ in range(500): v=[v]
        with self.assertRaises(ValueError): m.render({"a":v})
    def test_ordinary_still_works(self):
        self.assertIn(b'"a": 1',m.render({"a":1}))

if __name__=='__main__': unittest.main()
