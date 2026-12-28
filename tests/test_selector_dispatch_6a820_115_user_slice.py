import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1]
            / "tools" / "selector_dispatch_6a820_115.py")
    spec = importlib.util.spec_from_file_location("selector_dispatch_6a820_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class UserSliceTest(unittest.TestCase):
    def test_impossible_slice_refuses(self):
        m = _load()
        for key in ((b"abcd", 4), (b"abcd", 100), (b"", 8 + 1)):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    m.user_slice(key)

    def test_well_formed_control(self):
        m = _load()
        self.assertEqual(m.user_slice((b"abcd1234", 12)),
                         (b"abcd1234", 4))
        self.assertEqual(m.user_slice((b"", 8)), (b"", 0))


if __name__ == "__main__":
    unittest.main()
