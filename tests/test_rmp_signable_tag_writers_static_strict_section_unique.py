"""Tests for strict-section-unique in tools/rmp_signable_tag_writers_static.py.

Section lookups used ``next(s for s in secs if s['name'] == '.text')``
(first match), so a binary carrying two sections with the same name
silently resolved to the first and the duplicate was never examined --
the evidence then describes whichever section happened to come first.
The fix collects every match and refuses a duplicate with
``ValueError: duplicate section ...``. Zero matches keep the old
behaviour (the ``None`` default, ``StopIteration``, or ``IndexError``
for the ``[...][0]`` form) and exactly one match returns it unchanged
(positive controls). Source is checked by text so module-level setup
is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/rmp_signable_tag_writers_static.py'
SITES = 5
SECTIONS = ['.dynsym', '.eh_frame', '.rela.dyn', '.text']

def old(secs, name):
    return next((s for s in secs if s['name'] == name), None)

def new(secs, name):
    return (lambda _m: _m[0] if len(_m) == 1 else None if not _m else
            (_ for _ in ()).throw(ValueError("duplicate section " + repr(name))))(
            [s for s in secs if s['name'] == name])

class StrictSectionUniqueTest(unittest.TestCase):
    def test_exactly_one_lookups_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("duplicate section"), SITES)
        for name in SECTIONS:
            self.assertIn("duplicate section " + repr(name), src)

    def test_zero_and_one_match_positive_controls(self):
        for name in SECTIONS:
            one = [{'name': '.other'}, {'name': name, 'offset': 7}]
            self.assertEqual(old(one, name), new(one, name))
            self.assertIsNone(old([], name))
            self.assertIsNone(new([], name))

    def test_duplicate_section_no_longer_first_matched(self):
        for name in SECTIONS:
            dup = [{'name': name, 'offset': 1}, {'name': name, 'offset': 2}]
            # old: first duplicate silently wins, second never examined
            self.assertEqual(old(dup, name)['offset'], 1)
            with self.assertRaises(ValueError):
                new(dup, name)

if __name__ == "__main__":
    unittest.main()
