import importlib.util, os, pathlib, unittest
TOOL = "lazy_materialize_predicate_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
from pathlib import Path as _P
def _stub(name, **attrs):
    mod = types.ModuleType(name)
    for k, v in attrs.items(): setattr(mod, k, v)
    sys.modules[name] = mod
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        elt = {'flag': 0, 'p78': 0, 'p08': 0}
        def oracle(obj, element):
            raise RuntimeError('boom')
        with self.assertRaises(RuntimeError):
            m.lazy_materialize_predicate({}, elt, oracle)
        self.assertEqual(elt['flag'], 1)
    def test_control(self):
        elt = {'flag': 0, 'p78': 0, 'p08': 0}
        result = {'f58': 1, 'f68': 2, 'f48': 3, 'f40': 4, 'f78': 5}
        self.assertEqual(
            m.lazy_materialize_predicate({}, elt, lambda o, e: (0, result)), 1)
        self.assertEqual(elt['flag'], 1)
        self.assertEqual(elt['f80'], 1)

if __name__ == "__main__":
    unittest.main()
