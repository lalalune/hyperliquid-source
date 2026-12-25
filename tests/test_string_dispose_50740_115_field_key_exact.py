"""Exact field-key controls for tools/string_dispose_50740_115.py."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location(
        "string_dispose_50740_115", ROOT / "tools" / "string_dispose_50740_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Key(str):
    pass


class FieldKeyExactTests(unittest.TestCase):
    def test_str_subclass_field_keys_refuse(self):
        m = load()

        def record(inline=False):
            return m.Record({offset: m.StringField("ptr", 7, inline)
                             for offset in m.FIELD_OFFSETS})

        for name in ("inline", "pointer", "capacity"):
            rec = record()
            field = rec.fields[m.FIELD_OFFSETS[0]]
            field.__dict__[Key(name)] = field.__dict__.pop(name)
            with self.subTest(field=name):
                with self.assertRaisesRegex(ValueError, "missing field"):
                    m.dispose_record_strings(rec)
        rec = record()
        rec.__dict__[Key("fields")] = rec.__dict__.pop("fields")
        with self.assertRaisesRegex(ValueError, "missing field"):
            m.dispose_record_strings(rec)
        # Exact keys still dispose; inline pointer/capacity stay
        # unread even when respelled, as the routine leaves them.
        self.assertEqual(m.dispose_record_strings(record()),
                         [("ptr", 8)] * len(m.FIELD_OFFSETS))
        rec = record(inline=True)
        for field in rec.fields.values():
            for name in ("pointer", "capacity"):
                field.__dict__[Key(name)] = field.__dict__.pop(name)
        self.assertEqual(m.dispose_record_strings(rec), [])


if __name__ == "__main__":
    unittest.main()
