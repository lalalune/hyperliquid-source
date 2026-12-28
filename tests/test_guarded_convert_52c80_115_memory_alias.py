import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1]
            / "tools" / "guarded_convert_52c80_115.py")
    spec = importlib.util.spec_from_file_location("guarded_convert_52c80_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class MemoryAliasTest(unittest.TestCase):
    def test_wide_key_alias_refuses(self):
        m = _load()
        memory = {0x1000: 0x2000, 0x1000 + (1 << 64): 0x9999,
                  0x2058: 0}
        with self.assertRaises(ValueError):
            m.predicate_value(memory, 0x1000)

    def test_distinct_addresses_control(self):
        m = _load()
        self.assertEqual(
            m.predicate_value({0x1000: 0x2000, 0x2058: 0},
                              0x1000),
            (0x2001, 0x2000))


if __name__ == "__main__":
    unittest.main()
