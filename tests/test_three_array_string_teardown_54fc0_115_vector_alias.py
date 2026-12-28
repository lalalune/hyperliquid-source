import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1] / "tools"
            / "three_array_string_teardown_54fc0_115.py")
    spec = importlib.util.spec_from_file_location(
        "three_array_string_teardown_54fc0_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ThreeArrayAliasTest(unittest.TestCase):
    def test_aliased_vector_refuses(self):
        m = _load()
        # One elements list in two live vectors: each heap
        # element and the buffer were freed twice. One whole
        # triple in two fields frees its buffer twice even
        # when empty.
        elems = [(True, 20), (False, 0)]
        with self.assertRaises(ValueError):
            m.teardown({"A": (True, elems, 64),
                        "B": (True, elems, 64),
                        "C": (False, [], 0)})
        vec = (True, [], 64)
        with self.assertRaises(ValueError):
            m.teardown({"A": vec, "B": vec, "C": (False, [], 0)})

    def test_distinct_vectors_control(self):
        m = _load()
        # Distinct lists with equal elements are distinct
        # vectors; order and sizes are unchanged. A shared
        # empty list under null begins frees nothing.
        self.assertEqual(
            m.teardown({"A": (True, [(True, 20)], 64),
                        "B": (True, [(True, 20)], 64),
                        "C": (False, [], 0)}),
            [("elem", "A", 0, 21), ("buffer", "A", 64),
             ("elem", "B", 0, 21), ("buffer", "B", 64)])
        empty = []
        self.assertEqual(
            m.teardown({"A": (False, empty, 0),
                        "B": (False, empty, 0),
                        "C": (True, [], 32)}),
            [("buffer", "C", 32)])


if __name__ == "__main__":
    unittest.main()
