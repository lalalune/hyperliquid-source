import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1]
            / "tools" / "shared_table_resize_115.py")
    spec = importlib.util.spec_from_file_location("shared_table_resize_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HeaderCountTest(unittest.TestCase):
    def test_mismatched_header_refuses_before_release(self):
        m = _load()
        for header, count in ((5, 1), (1, 3), (0, 1)):
            control = m.Control(5, 5)
            table = m.Table(header, [(i, control)
                                     for i in range(count)])
            with self.subTest(header=header, count=count):
                with self.assertRaises(ValueError):
                    m.release_table(table, True)
                self.assertEqual(control.use, 5)

    def test_matching_header_control(self):
        m = _load()
        control = m.Control(3, 3)
        m.release_table(m.Table(2, [(1, control),
                                    (2, control)]), True)
        self.assertEqual(control.use, 1)


if __name__ == "__main__":
    unittest.main()
