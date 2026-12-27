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

m=load('last_index_predicate_115')
class Evil:
    def __repr__(self): raise RuntimeError("boom")
class T(unittest.TestCase):
    def test_raising_repr_still_refuses(self):
        with self.assertRaises(ValueError):
            m.last_index_predicate(Evil(),1,0,2)
    def test_ordinary_predicate_still_answers(self):
        self.assertEqual(m.last_index_predicate(1,1,0,2),1)

if __name__=='__main__': unittest.main()
