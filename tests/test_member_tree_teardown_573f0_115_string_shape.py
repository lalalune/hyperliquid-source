import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1] / "tools"
            / "member_tree_teardown_573f0_115.py")
    spec = importlib.util.spec_from_file_location(
        "member_tree_teardown_573f0_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _one(m, string):
    return m.teardown(1, {1: {"next": None, "child": None,
                              "string": string}})


class MemberTreeStringShapeTest(unittest.TestCase):
    def test_impossible_string_spellings_refuse(self):
        m = _load()
        # Short form holds at most 15 bytes inline; a heap
        # capacity below the text length sized-deletes an
        # allocation smaller than the string.
        for string in [("x" * 20, None), ("x" * 20, 5),
                       ("\u00e9" * 8, None)]:
            with self.subTest(string=string):
                with self.assertRaises(ValueError):
                    _one(m, string)

    def test_well_formed_strings_control(self):
        m = _load()
        self.assertEqual(
            _one(m, ("x" * 15, None))[1],
            ("dispose_string", 1, "manual", "short"))
        self.assertEqual(
            _one(m, ("x" * 20, 20))[1],
            ("dispose_string", 1, "manual", "sized", 21))
        self.assertEqual(
            _one(m, ("hi", 20))[1],
            ("dispose_string", 1, "manual", "sized", 21))


if __name__ == "__main__":
    unittest.main()
