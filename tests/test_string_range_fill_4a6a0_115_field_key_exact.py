"""Exact field-key controls for tools/string_range_fill_4a6a0_115.py."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location(
        "string_range_fill_4a6a0_115",
        ROOT / "tools" / "string_range_fill_4a6a0_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Key(str):
    pass


class FieldKeyExactTests(unittest.TestCase):
    def test_str_subclass_field_keys_refuse(self):
        m = load()
        # Short path reads buffer; data reads size.
        for name, source in (("buffer", b"hi"),):
            obj = m.fresh_string()
            obj.__dict__[Key(name)] = obj.__dict__.pop(name)
            with self.subTest(field=name):
                with self.assertRaisesRegex(ValueError, "missing field"):
                    m.string_range_fill(obj, source)
        obj = m.fresh_string()
        m.string_range_fill(obj, b"hi")
        obj.__dict__[Key("size")] = obj.__dict__.pop("size")
        with self.subTest(field="size"):
            with self.assertRaisesRegex(ValueError, "missing field"):
                obj.data
        # Long path reads inline/abandoned_heap_buffer.
        for name in ("inline", "abandoned_heap_buffer"):
            obj = m.fresh_string()
            obj.__dict__[Key(name)] = obj.__dict__.pop(name)
            with self.subTest(field=name):
                with self.assertRaisesRegex(ValueError, "missing field"):
                    m.string_range_fill(obj, b"x" * 20)
        # Exact keys still fill short and long.
        obj = m.fresh_string()
        self.assertIs(m.string_range_fill(obj, b"hi"), obj)
        self.assertEqual(obj.data, b"hi")
        self.assertEqual(obj.terminator, 0)
        obj = m.fresh_string()
        m.string_range_fill(obj, b"x" * 20)
        self.assertEqual(obj.data, b"x" * 20)
        self.assertFalse(obj.inline)


if __name__ == "__main__":
    unittest.main()
