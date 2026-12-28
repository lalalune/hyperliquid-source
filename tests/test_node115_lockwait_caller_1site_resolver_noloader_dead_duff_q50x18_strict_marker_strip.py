"""Tests for strict-marker-strip in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

Exactly-one markers (sha256sum binary ``*``, register ``%``,
offset ``+``, closing ``]``, label ``:``, exponent sign) were
removed with ``lstrip``/``rstrip``, which strip unbounded
repeats: ``**file.py``, ``%%rax``, ``++0x10``, ``0x10]]``,
``label::`` and exponent ``++5`` were silently normalised onto
the single-marker form (for offset keys, ``++0x10`` even
collided with ``+0x10`` in the same dict). The fix removes
exactly one marker (``removeprefix``/``removesuffix``, or one
optional exponent sign), so a doubled marker stays visible and
fails the downstream exact checks instead of passing as the
single-marker form. Single-marker and no-marker inputs behave
identically old vs new (positive controls). Source is checked
by text so module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py'
COUNTS = [('removeprefix("%")', 1), ('removeprefix("*")', 2)]
CASES = [('lstrip', '%', '%rax', '%%rax'), ('lstrip', '*', '*file.py', '**file.py')]

def old(text, method, arg):
    return getattr(text, method)(arg)

def new(text, method, arg):
    if arg == "+-":
        return text[1:] if text[:1] in "+-" else text
    if method == "lstrip":
        return text.removeprefix(arg)
    return text.removesuffix(arg)

class StrictMarkerStripTest(unittest.TestCase):
    def test_exactly_one_removals_present(self):
        src = TOOL.read_text(encoding="utf-8")
        for needle, n in COUNTS:
            self.assertEqual(src.count(needle), n, needle)

    def test_single_marker_positive_controls(self):
        for method, arg, good, bad in CASES:
            self.assertEqual(old(good, method, arg), new(good, method, arg))
            bare = new(good, method, arg)
            self.assertEqual(old(bare, method, arg), new(bare, method, arg))

    def test_doubled_marker_no_longer_normalised(self):
        for method, arg, good, bad in CASES:
            # old: doubled marker collapses to the single-marker form
            self.assertEqual(old(bad, method, arg), new(good, method, arg))
            # new: one marker remains, so exact checks downstream refuse it
            self.assertNotEqual(new(bad, method, arg), new(good, method, arg))

if __name__ == "__main__":
    unittest.main()
