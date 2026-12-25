"""Exact heap-pointer controls for tools/string_dispose_50740_115.py."""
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


class PointerExactTests(unittest.TestCase):
    def test_heap_pointer_must_be_nonempty_exact_str(self):
        m = load()

        class Ptr(str):
            pass

        def record(pointer, inline=False):
            return m.Record({offset: m.StringField(pointer, 7, inline)
                             for offset in m.FIELD_OFFSETS})

        for bad in (None, "", 123, b"ptr", True, Ptr("ptr")):
            with self.subTest(pointer=bad):
                with self.assertRaisesRegex(ValueError, "non-empty exact"):
                    m.dispose_record_strings(record(bad))
        self.assertEqual(m.dispose_record_strings(record(None, True)), [])
        self.assertEqual(
            m.dispose_record_strings(record("ptr")),
            [("ptr", 8)] * len(m.FIELD_OFFSETS))


if __name__ == "__main__":
    unittest.main()
