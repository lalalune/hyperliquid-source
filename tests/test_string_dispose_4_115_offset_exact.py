"""Exact field-offset key controls for tools/string_dispose_4_115.py."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location(
        "string_dispose_4_115", ROOT / "tools" / "string_dispose_4_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class OffsetExactTests(unittest.TestCase):
    def test_offset_keys_must_be_exact_ints(self):
        m = load()

        class Offset(int):
            pass

        def fields(spell):
            return {spell(offset): m.StringField("ptr", 7, False)
                    for offset in m.FIELD_OFFSETS}

        for spell in (float, Offset):
            with self.subTest(spell=spell):
                with self.assertRaisesRegex(ValueError, "missing string field"):
                    m.Record(fields(spell))
                record = m.Record(fields(int))
                record.fields = fields(spell)
                with self.assertRaisesRegex(ValueError, "missing string field"):
                    m.dispose_record_strings(record)
        record = m.Record(fields(int))
        record.fields["unread"] = object()
        self.assertEqual(m.dispose_record_strings(record),
                         [("ptr", 8)] * len(m.FIELD_OFFSETS))


if __name__ == "__main__":
    unittest.main()
