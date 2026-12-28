import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "configoptions_default_ctor_115", tools / "configoptions_default_ctor_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SurrogateCopyTest(unittest.TestCase):
    def test_surrogate_delimiter_copy_refuses(self):
        m = _load()
        options = m.ConfigOptions()
        options.delimiter = "\ud800"
        with self.assertRaises(ValueError):
            options.copy([])

    def test_normal_delimiter_control(self):
        m = _load()
        options = m.ConfigOptions()
        copied = options.copy([])
        copied.destroy([])
        options.destroy([])

    def test_malformed_weak_count_copy_refuses(self):
        m = _load()
        options = m.ConfigOptions()
        options.registry.cb.weak_count = "x"
        before = options.registry.cb.use_count
        with self.assertRaises(ValueError):
            options.copy([])
        self.assertEqual(options.registry.cb.use_count, before)


if __name__ == "__main__":
    unittest.main()
