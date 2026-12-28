import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "default_gated_predicate_getter_115", tools / "default_gated_predicate_getter_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _outer(slot):
    return {"field788": {"field950": {"slot": slot}, "field30": 0}}


class OverrideMutatesOutTest(unittest.TestCase):
    def test_mutating_bad_override_restores_out(self):
        m = _load()
        out = [42]
        def bad(obj, arg):
            out[0] = 99
            return True
        with self.assertRaises(ValueError):
            m.predicate_getter(_outer(bad), out)
        self.assertEqual(out, [42])

    def test_plain_override_control(self):
        m = _load()
        out = [42]
        self.assertEqual(m.predicate_getter(_outer(lambda o, a: 1), out), 1)
        self.assertEqual(out, [1])

    def test_resize_then_raise_restores_out(self):
        m = _load()
        out = [42]
        def bad(obj, arg):
            out.append(99)
            raise RuntimeError("boom")
        with self.assertRaises(RuntimeError):
            m.predicate_getter(_outer(bad), out)
        self.assertEqual(out, [42])

    def test_resize_then_valid_return_restores_out(self):
        m = _load()
        out = [42]
        def bad(obj, arg):
            out.append(99)
            return 1
        with self.assertRaises(ValueError):
            m.predicate_getter(_outer(bad), out)
        self.assertEqual(out, [42])


if __name__ == "__main__":
    unittest.main()
