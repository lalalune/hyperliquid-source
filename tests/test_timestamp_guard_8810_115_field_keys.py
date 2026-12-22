"""Exact factory/describe field keys for timestamp_guard_8810_115."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location(
        "timestamp_guard_8810_115",
        ROOT / "tools" / "timestamp_guard_8810_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class S(str):
    pass


class FieldKeyTests(unittest.TestCase):
    def test_missing_and_respelled_fields_refuse(self):
        m = load()
        describe = lambda o: {"field_0x28": None}  # noqa: E731
        name = lambda o: "cf"  # noqa: E731
        for factory in ({},
                        {"slot_0x3e8": "default"},
                        {S("slot_0x3e8"): "default",
                         "field_0x740": object()},
                        {"slot_0x3e8": "default",
                         S("field_0x740"): object()}):
            events = []
            with self.subTest(factory=repr(factory)):
                with self.assertRaisesRegex(ValueError, "missing field"):
                    m.timestamp_guard(factory, None, describe, name, events)
                self.assertEqual(events, [])
        for target in ({}, {S("field_0x28"): None}):
            events = []
            with self.subTest(target=repr(target)):
                with self.assertRaisesRegex(ValueError, "missing field"):
                    m.timestamp_guard(None, object(),
                                      lambda o: target, name, events)
        # Exact keys still resolve and gate as before; a callable
        # slot arm never reads field_0x740.
        events = []
        status = m.timestamp_guard(
            {"slot_0x3e8": lambda f: object()}, None,
            describe, name, events)
        self.assertEqual(status.code, m.CODE_OK)
        events = []
        status = m.timestamp_guard(
            {"slot_0x3e8": "default", "field_0x740": object()},
            None, describe, name, events)
        self.assertEqual(status.code, m.CODE_OK)


if __name__ == "__main__":
    unittest.main()
