"""Tests for strict-next-unique in tools/re010_action_msgpack_number_identifier_115.py.

Equality lookups used ``next(row for row in rows if row[key] == want)``
(and the defaulted form), which silently returns the first match when
several rows match: a duplicate slot/label/start record is masked and
the tool attests whichever record happened to come first instead of
refusing the ambiguous evidence. The fix materialises the match
iterator, refuses a second match, and otherwise preserves the old
behaviour exactly (unique match returned, missing match still
``StopIteration`` / the default). Source is checked by text so
module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/re010_action_msgpack_number_identifier_115.py'
SITES = 9

def new1(gen):
    it = iter(gen); sentinel = object(); value = next(it)
    return (value if next(it, sentinel) is sentinel
            else (_ for _ in ()).throw(ValueError(
                "strict-next-unique: ambiguous first-match lookup")))

def new2(gen, default):
    it = iter(gen); sentinel = object(); value = next(it, sentinel)
    return (default if value is sentinel
            else (value if next(it, sentinel) is sentinel
                  else (_ for _ in ()).throw(ValueError(
                      "strict-next-unique: ambiguous first-match lookup"))))

ROWS = [{"slot": 1, "v": "first"}, {"slot": 1, "v": "second"},
        {"slot": 2, "v": "other"}]

class StrictNextUniqueTest(unittest.TestCase):
    def test_guard_present_at_every_site(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("strict-next-unique"), SITES)

    def test_unique_match_positive_controls(self):
        self.assertEqual(new1(r for r in ROWS if r["slot"] == 2), ROWS[2])
        self.assertEqual(new2((r for r in ROWS if r["slot"] == 2), None),
                         ROWS[2])
        # old behaviour on a unique match is identical
        self.assertEqual(next(r for r in ROWS if r["slot"] == 2), ROWS[2])

    def test_missing_match_unchanged(self):
        with self.assertRaises(StopIteration):
            new1(r for r in ROWS if r["slot"] == 9)
        self.assertIsNone(new2((r for r in ROWS if r["slot"] == 9), None))

    def test_duplicate_match_refused(self):
        # old: silently returns the first of the two slot-1 rows
        self.assertEqual(next(r for r in ROWS if r["slot"] == 1), ROWS[0])
        with self.assertRaises(ValueError):
            new1(r for r in ROWS if r["slot"] == 1)
        with self.assertRaises(ValueError):
            new2((r for r in ROWS if r["slot"] == 1), None)

if __name__ == "__main__":
    unittest.main()
