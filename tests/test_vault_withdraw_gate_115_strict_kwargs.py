"""Tests for strict-kwargs in tools/vault_withdraw_gate_115.py.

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
TOOL = ROOT / 'tools/vault_withdraw_gate_115.py'
CLS = 'Case'
FIELDS = ['name', 'tag', 'set_keys', 'set_len', 'set_height', 'set_seed', 'set_root_null', 'leader', 'self_key', 'b6', 'lock_bits', 'store', 'entries', 'head', 'cap', 'height', 'seed', 'root_null', 'search', 'mode', 'amount', 'date_in', 'mode2', 'min_left', 'fees', 'default_fee', 'avail', 'default_avail', 'locked', 'flag', 'chunks', 'bad_order']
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
