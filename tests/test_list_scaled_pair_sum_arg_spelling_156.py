import importlib, importlib.util, os, sys, unittest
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

m = load('list_scaled_pair_sum_115')
class T(unittest.TestCase):
    def test_bool_arg_refused_before_callee(self):
        header = m.ListHeader(); header.first = m.ListNode("p", header)
        calls = []
        with self.assertRaises(ValueError):
            m.list_scaled_pair_sum(header, lambda *a: calls.append(a) or (1, 2), True, 0)
        self.assertEqual(calls, [])
    def test_ordinary_args_forwarded_unchanged(self):
        header = m.ListHeader(); header.first = m.ListNode("p", header)
        seen = []
        result = m.list_scaled_pair_sum(header, lambda p, a, b: seen.append((a, b)) or (3, 4), 5, 7)
        self.assertEqual(seen, [(5, 7)])
        self.assertEqual(result, (3, 4))
if __name__ == '__main__': unittest.main()
