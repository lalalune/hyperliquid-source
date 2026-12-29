"""Tests for strict-kwargs in tools/re014_funding_collect_115.py.

Case.__init__(**kw) silently ignored unknown keyword fields:
a typo'd field name was dropped (slots form: the intended field
stayed at its None/0 default; defaults form: a stray attribute
was created while the intended default stood), so a misspelled
decoder/case field produced a silently wrong record instead of
an error. The fix refuses unknown fields with TypeError, like a
normal explicit-signature constructor. Known-field and omitted-
field construction is unchanged (positive controls). Source is
checked by text so module-level setup is not run.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools/re014_funding_collect_115.py'
CLS = 'Case'
FIELDS = ['name', 'ids', 'members', 'height', 'chunks', 'stale', 'len_a', 'len_b', 'oracles', 'premium', 'cap', 'len0', 'total', 'mig', 'splits', 'minimum', 'nthreads', 'worker', 'left', 'right', 'lens', 'weird']
KIND = 'slots'

class Old:
    __slots__ = tuple(FIELDS)
    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))

class New:
    __slots__ = tuple(FIELDS)
    def __init__(self, **kw):
        _unknown = sorted(set(kw) - set(FIELDS))
        if _unknown:
            raise TypeError("unknown %s field(s): %r" % (CLS, _unknown))
        for k in self.__slots__:
            setattr(self, k, kw.get(k))

class StrictKwargsTest(unittest.TestCase):
    def test_unknown_field_check_present(self):
        src = TOOL.read_text(encoding="utf-8")
        self.assertEqual(src.count("unknown %s field(s)" % CLS), 1)
        self.assertIn("_unknown = sorted(set(kw) - ", src)

    def test_known_fields_positive_controls(self):
        kw = {FIELDS[0]: 1}
        if len(FIELDS) > 1:
            kw[FIELDS[1]] = 2
        old, new = Old(**kw), New(**kw)
        for k in FIELDS:
            self.assertEqual(getattr(old, k), getattr(new, k))
        self.assertEqual([getattr(Old(), k) for k in FIELDS],
                         [getattr(New(), k) for k in FIELDS])

    def test_unknown_field_no_longer_dropped(self):
        typo = FIELDS[0] + "_typo"
        old = Old(**{typo: 99})
        # old: silently dropped, intended field stays default
        self.assertIsNone(getattr(old, FIELDS[0]))
        with self.assertRaises(TypeError):
            New(**{typo: 99})

if __name__ == "__main__":
    unittest.main()
