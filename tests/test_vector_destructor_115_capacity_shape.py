import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1]
            / "tools" / "vector_destructor_115.py")
    spec = importlib.util.spec_from_file_location("vector_destructor_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CapacityShapeTest(unittest.TestCase):
    def _element(self, m):
        return {"trees": {o: None for o in m.TREE_OFFSETS},
                "strings": {o: m.StringField("inline")
                            for o in m.STRING_OFFSETS}}

    def test_non_multiple_capacity_refuses(self):
        m = _load()
        for capacity in (m.ELEMENT_STRIDE + 1,
                         2 * m.ELEMENT_STRIDE - 1, 1):
            with self.subTest(capacity=capacity):
                with self.assertRaises(ValueError):
                    m.destroy_vector({
                        "begin_present": True,
                        "elements": [self._element(m)],
                        "capacity_bytes": capacity})

    def test_whole_slot_capacity_control(self):
        m = _load()
        self.assertEqual(
            m.destroy_vector({
                "begin_present": True,
                "elements": [self._element(m)],
                "capacity_bytes": 2 * m.ELEMENT_STRIDE}),
            [("delete-storage", 2 * m.ELEMENT_STRIDE)])


if __name__ == "__main__":
    unittest.main()
