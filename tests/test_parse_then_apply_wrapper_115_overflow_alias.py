import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "parse_then_apply_wrapper_115",
        tools / "parse_then_apply_wrapper_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class OverflowAliasTest(unittest.TestCase):
    def test_overflow_aliasing_parsed_or_type_info_refuses(self):
        m = _load()
        parsed = {"unknown": "1"}
        with self.assertRaises(ValueError):
            m.apply_loop(parsed, {}, 0, "ctx", parsed)
        type_info = {}
        with self.assertRaises(ValueError):
            m.apply_loop({"unknown": "1"}, type_info, 0, "ctx",
                         type_info)
        self.assertEqual(parsed, {"unknown": "1"})
        self.assertEqual(type_info, {})

    def test_distinct_overflow_control(self):
        m = _load()
        overflow = {}
        status, applied, out = m.apply_loop(
            {"unknown": "1", "known": "2"},
            {"known": {"verification": 0}}, 0, "ctx", overflow)
        self.assertTrue(status.ok)
        self.assertEqual(applied, {"known": "2"})
        self.assertEqual(out, {"unknown": "1"})


if __name__ == "__main__":
    unittest.main()
