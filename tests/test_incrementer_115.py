"""Tests for tools/incrementer_115.py (node #115 incrementer leaf
at 0x5d8d0b0 and its sole call site's branch).

Run with: python3 tests/test_incrementer_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from incrementer_115 import increment_field70, site_disposition

CHECKS = []


def check(name, fn):
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - test harness reports
        print("FAIL %s: %r" % (name, exc))
        return False
    print("ok %s" % name)
    return True


def expect_equal(got, want):
    if got != want:
        raise AssertionError("got %r, want %r" % (got, want))


def test_increment_zero():
    obj = {0x70: 0}
    expect_equal(increment_field70(obj), 1)
    expect_equal(obj[0x70], 1)


def test_increment_value():
    obj = {0x70: 41}
    expect_equal(increment_field70(obj), 42)
    expect_equal(obj[0x70], 42)


def test_increment_wraps():
    obj = {0x70: 0xFFFFFFFF}
    expect_equal(increment_field70(obj), 0)
    expect_equal(obj[0x70], 0)


def test_increment_masks_to_32_bits():
    obj = {0x70: (1 << 32) | 7}
    expect_equal(increment_field70(obj), 8)


def test_increment_twice():
    obj = {0x70: 5}
    increment_field70(obj)
    expect_equal(increment_field70(obj), 7)
    expect_equal(obj[0x70], 7)


def test_increment_missing_raises():
    try:
        increment_field70({})
    except ValueError:
        return
    raise AssertionError("missing +0x70 did not raise")


def test_increment_leaves_other_fields():
    obj = {0x70: 3, 0x18: 99, 0x40: 7}
    increment_field70(obj)
    expect_equal(obj[0x18], 99)
    expect_equal(obj[0x40], 7)


def test_site_null_arm_increments_and_stores():
    obj = {0x70: 10}
    expect_equal(site_disposition(obj, 0), 11)
    expect_equal(obj[0x70], 11)


def test_site_null_arm_wraps():
    obj = {0x70: 0xFFFFFFFF}
    expect_equal(site_disposition(obj, 0), 0)
    expect_equal(obj[0x70], 0)


def test_site_taken_arm_no_increment():
    obj = {0x70: 10}
    expect_equal(site_disposition(obj, 12345), None)
    expect_equal(obj[0x70], 10)


def test_site_taken_arm_nonzero_pointer():
    obj = {0x70: 0}
    expect_equal(site_disposition(obj, 0x5D8CF70), None)
    expect_equal(obj[0x70], 0)


def test_site_null_arm_missing_raises():
    try:
        site_disposition({}, 0)
    except ValueError:
        return
    raise AssertionError("missing +0x70 on null arm did not raise")


def test_increment_rejects_bool_and_non_integer():
    for bad in (True, 1.5, "7", None):
        obj = {0x70: bad}
        try:
            increment_field70(obj)
        except ValueError:
            expect_equal(obj[0x70], bad)
        else:
            raise AssertionError("accepted %r" % (bad,))


def test_site_rejects_bool_and_non_integer_lookup():
    for bad in (False, True, 0.0, "0", None):
        obj = {0x70: 10}
        try:
            site_disposition(obj, bad)
        except ValueError:
            expect_equal(obj[0x70], 10)
        else:
            raise AssertionError("accepted lookup %r" % (bad,))


def test_site_lookup_wraps_at_qword_width():
    obj = {0x70: 10}
    expect_equal(site_disposition(obj, 1 << 64), 11)
    obj = {0x70: 10}
    expect_equal(site_disposition(obj, -1), None)
    expect_equal(obj[0x70], 10)


def test_rejects_int_subclass_field_and_lookup():
    class SubInt(int):
        pass

    class EvilAnd(int):
        # Face value differs from what ``value & mask`` reports.
        def __new__(cls, value, reported):
            obj = super().__new__(cls, value)
            obj.reported = reported
            return obj

        def __and__(self, mask):
            return self.reported

    # A subclass field must not be incremented and written back,
    # including one whose __and__ spells a different dword.
    for bad in (SubInt(10), EvilAnd(0, 0xFFFFFFFF), EvilAnd(41, 7)):
        obj = {0x70: bad}
        try:
            increment_field70(obj)
        except ValueError:
            expect_equal(obj[0x70], bad)
        else:
            raise AssertionError("accepted field %r" % (bad,))
    # A subclass lookup must not select the arm: EvilAnd(12345, 0)
    # would otherwise trigger the increment on the taken arm, and
    # EvilAnd(0, 1) would suppress it on the null arm.
    for bad in (SubInt(0), SubInt(5), EvilAnd(12345, 0), EvilAnd(0, 1)):
        obj = {0x70: 10}
        try:
            site_disposition(obj, bad)
        except ValueError:
            expect_equal(obj[0x70], 10)
        else:
            raise AssertionError("accepted lookup %r" % (bad,))


def test_site_taken_arm_leaves_obj_unread():
    class SubInt(int):
        pass

    # The taken arm never calls the leaf, so obj is not read at
    # all: a missing or malformed +0x70 field cannot raise there.
    expect_equal(site_disposition({}, 5), None)
    expect_equal(site_disposition({0x70: SubInt(1)}, 5), None)
    expect_equal(site_disposition({0x70: "x"}, -1), None)


def test_increment_rejects_non_dict_obj():
    # A list holding the value 0x70 passes ``0x70 in obj`` and would
    # take the read/store at index 0x70; it is not the documented
    # offset dict and must be refused untouched.
    obj = [0] * 0x71
    obj[0] = 0x70
    obj[0x70] = 5
    try:
        increment_field70(obj)
    except ValueError:
        expect_equal(obj[0x70], 5)
    else:
        raise AssertionError("accepted list obj")

    class SpellingDict(dict):
        def __getitem__(self, key):
            return 41

    try:
        increment_field70(SpellingDict({0x70: 5}))
    except ValueError:
        pass
    else:
        raise AssertionError("accepted dict subclass obj")

    # A float key hashes and compares equal to the offset; the field
    # must be stored under the exact int offset, not 112.0.
    obj = {112.0: 5}
    try:
        increment_field70(obj)
    except ValueError:
        expect_equal(obj, {112.0: 5})
    else:
        raise AssertionError("accepted float offset key")

    # The taken arm still never reads obj, malformed or not.
    expect_equal(site_disposition([0x70], 5), None)


def main():
    tests = [
        ("increment_zero", test_increment_zero),
        ("increment_value", test_increment_value),
        ("increment_wraps", test_increment_wraps),
        ("increment_masks_to_32_bits", test_increment_masks_to_32_bits),
        ("increment_twice", test_increment_twice),
        ("increment_missing_raises", test_increment_missing_raises),
        ("increment_leaves_other_fields", test_increment_leaves_other_fields),
        ("site_null_arm_increments_and_stores",
         test_site_null_arm_increments_and_stores),
        ("site_null_arm_wraps", test_site_null_arm_wraps),
        ("site_taken_arm_no_increment", test_site_taken_arm_no_increment),
        ("site_taken_arm_nonzero_pointer", test_site_taken_arm_nonzero_pointer),
        ("site_null_arm_missing_raises", test_site_null_arm_missing_raises),
        ("increment_rejects_bool_and_non_integer",
         test_increment_rejects_bool_and_non_integer),
        ("site_rejects_bool_and_non_integer_lookup",
         test_site_rejects_bool_and_non_integer_lookup),
        ("site_lookup_wraps_at_qword_width",
         test_site_lookup_wraps_at_qword_width),
        ("rejects_int_subclass_field_and_lookup",
         test_rejects_int_subclass_field_and_lookup),
        ("site_taken_arm_leaves_obj_unread",
         test_site_taken_arm_leaves_obj_unread),
        ("increment_rejects_non_dict_obj",
         test_increment_rejects_non_dict_obj),
    ]
    passed = sum(check(name, fn) for name, fn in tests)
    print("%d/%d checks pass" % (passed, len(tests)))
    if passed != len(tests):
        raise SystemExit(1)




import unittest as _unittest_1445
def _pinned_constants_refused_1445():
    # MASK32 rebound moved the +0x70 dword width and its wrap, MASK64
    # rebound moved the lookup qword zero test; either name deleted
    # crashed raw.
    import incrementer_115 as mod
    names = ('MASK32', 'MASK64')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.increment_field70({0x70: 41})
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.MASK32 = 0
        try:
            refused()
        finally:
            mod.MASK32 = saved['MASK32']
        del mod.MASK32
        try:
            refused()
        finally:
            mod.MASK32 = saved['MASK32']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    obj = {0x70: 41}
    assert mod.increment_field70(obj) == 42
    assert obj[0x70] == 42
    wrap = {0x70: 0xFFFFFFFF}
    assert mod.increment_field70(wrap) == 0
    assert wrap[0x70] == 0
    taken = {0x70: 41}
    assert mod.site_disposition(taken, 1) is None
    assert taken[0x70] == 41
    assert mod.site_disposition({0x70: 41}, 0) == 42


class PinnedConstantsRefused1445(_unittest_1445.TestCase):
    def test_pinned_constants_refused_1445(self):
        _pinned_constants_refused_1445()

if __name__ == "__main__":
    main()
