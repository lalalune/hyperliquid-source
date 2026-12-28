import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "pipeline_dispatch_115", tools / "pipeline_dispatch_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ScanCreatesFieldTest(unittest.TestCase):
    def test_scan_creating_field_is_honoured(self):
        m = _load()
        obj = {}
        result = m.dispatch(
            obj, "a", 1,
            lambda o: o.__setitem__(0x10, 5),
            lambda o, delta, arg2, arg: (delta, arg2, arg))
        self.assertEqual(result, (64, 5 + 0x368, "a"))
        self.assertEqual(obj, {0x10: 5})

    def test_missing_field_still_refused_without_scan(self):
        m = _load()
        with self.assertRaises(ValueError):
            m.dispatch({}, "a", 0, lambda o: None, lambda *a: 1)
        self.assertEqual(
            m.dispatch({0x10: 5}, "a", 1, lambda o: None,
                       lambda o, delta, arg2, arg: (delta, arg2, arg)),
            (64, 5 + 0x368, "a"))


if __name__ == "__main__":
    unittest.main()
