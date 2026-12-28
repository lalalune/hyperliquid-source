import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "filter_pass_115", tools / "filter_pass_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _obj(m):
    return m.PassObject(1, [(2, 100)], [],
                        {(100, 0): m.Element(10, 1, 9, 2, 10),
                         (100, 1): m.Element(20, 1, 9, 2, 10)})


class PredicateClearsScanTest(unittest.TestCase):
    def test_clearing_predicate_refuses_and_restores(self):
        m = _load()
        obj = _obj(m)
        calls = [0]
        def pred(*args):
            calls[0] += 1
            if calls[0] == 2:
                obj.scan_inline.clear()
            return False
        with self.assertRaises(ValueError):
            m.filter_pass(obj, pred)
        self.assertEqual(obj.scan_records, [(0, 10)])

    def test_plain_predicate_control(self):
        m = _load()
        obj = _obj(m)
        m.filter_pass(obj, lambda *args: False)
        self.assertEqual(obj.scan_records, [(0, 10), (0, 20)])


if __name__ == "__main__":
    unittest.main()
