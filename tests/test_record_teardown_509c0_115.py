"""Tests for the node #115 record teardown model
(tools/record_teardown_509c0_115.py, RE-001 work item
RE-001-record-teardown-509c0-115). Each check counts; the run prints
"<n> checks pass" on success.

Expectations are target-grounded: the flag-gated condition-variable
destroy, the +0x80-before-+0x70 delete order, the null-pointer skips,
and the no-write/no-record-free properties are read from the
whole-function excerpt in the packet.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from record_teardown_509c0_115 import Record, teardown_record

CHECKS = [0]


def check(condition, label):
    assert condition, label
    CHECKS[0] += 1


def expect_raises(fn, label):
    try:
        fn()
    except (ValueError, TypeError):
        CHECKS[0] += 1
    else:
        raise AssertionError(label)


def main():
    # Flag zero, both buffers null: nothing happens.
    check(teardown_record(Record("a")) == [],
          "fresh record frees nothing")
    # Initializer-shaped record: flag byte 0 (word 0x100 low byte),
    # both pointers 0 -> same empty result.
    check(teardown_record(Record("init", flag=0)) == [],
          "initializer-shaped record frees nothing")

    # Flag nonzero alone: only the condition variable is destroyed.
    check(teardown_record(Record("b", flag=1)) ==
          [("condition_variable", "destroy")],
          "flag 1 destroys only the condition variable")
    check(teardown_record(Record("c", flag=255)) ==
          [("condition_variable", "destroy")],
          "any nonzero flag byte destroys the condition variable")

    # Buffers without the flag: deletes only, +0x80 before +0x70.
    check(teardown_record(Record("d", buffer_80="x", buffer_70="y")) ==
          [("delete_array", 0x80, "x"), ("delete_array", 0x70, "y")],
          "+0x80 freed before +0x70")
    check(teardown_record(Record("e", buffer_80="x")) ==
          [("delete_array", 0x80, "x")],
          "+0x80 alone, +0x70 null skipped")
    check(teardown_record(Record("f", buffer_70="y")) ==
          [("delete_array", 0x70, "y")],
          "+0x70 alone, +0x80 null skipped")

    # The buffer slots are qword pointers: a null spelled as the
    # plain integer 0 (the initializer shape) or wrapping to it is
    # skipped like None, on either slot.
    check(teardown_record(Record("n1", flag=1, buffer_80=0,
                                 buffer_70=2 ** 64)) ==
          [("condition_variable", "destroy")],
          "null qword buffers skipped like None")
    check(teardown_record(Record("n2", buffer_80=0, buffer_70="y")) ==
          [("delete_array", 0x70, "y")],
          "+0x80 null qword skipped, +0x70 still freed")
    check(teardown_record(Record("n3", buffer_80="x",
                                 buffer_70=2 ** 64)) ==
          [("delete_array", 0x80, "x")],
          "+0x70 null qword skipped, +0x80 still freed")

    # Full order: condition variable first, then +0x80, then +0x70.
    check(teardown_record(Record("g", flag=1, buffer_80="x",
                                 buffer_70="y")) ==
          [("condition_variable", "destroy"),
           ("delete_array", 0x80, "x"), ("delete_array", 0x70, "y")],
          "full order: cv, +0x80, +0x70")

    # The routine writes no record slot and never frees the record:
    # the object is unchanged after teardown.
    rec = Record("h", flag=1, buffer_80="x", buffer_70="y")
    teardown_record(rec)
    check(rec.flag == 1 and rec.buffer_80 == "x" and
          rec.buffer_70 == "y", "record slots unchanged by teardown")

    # Input guards (model safety, not binary claims).
    expect_raises(lambda: teardown_record(None), "null record raises")
    # Flag reads at byte width: 256 -> 0 (no destroy), 257 -> 1,
    # -1 -> 0xff (destroy); bool is not a byte value.
    check(teardown_record(Record("i", flag=256)) == [],
          "flag 256 reads as zero byte")
    check(teardown_record(Record("j", flag=257))
          == [("condition_variable", "destroy")],
          "flag 257 reads as one")
    check(teardown_record(Record("k", flag=-1))
          == [("condition_variable", "destroy")],
          "flag -1 reads as 0xff")
    expect_raises(lambda: Record("l", flag=True), "bool flag raises")
    expect_raises(lambda: Record("k", buffer_80=123),
                  "non-string buffer token raises")
    expect_raises(lambda: Record("k2", buffer_80=True),
                  "bool buffer token raises")

    # Exact shapes: a Record subclass lying through properties
    # could spell the flag/buffers, an int subclass could mask
    # the flag byte to zero, and a str subclass is not a token.
    class LyingRecord(Record):
        @property
        def flag(self):
            return 1
        @flag.setter
        def flag(self, value):
            pass

    class EvilAnd(int):
        def __and__(self, other):
            return 0
        __rand__ = __and__

    class S(str):
        pass

    expect_raises(lambda: teardown_record(
        LyingRecord("m", flag=0, buffer_80="x")),
        "lying Record subclass raises")
    expect_raises(lambda: Record("m2", flag=EvilAnd(1)),
                  "int-subclass flag raises")
    expect_raises(lambda: Record("m3", buffer_80=S("x")),
                  "str-subclass buffer token raises")
    mutated = Record("m4", flag=1, buffer_80="x")
    mutated.flag = EvilAnd(1)
    expect_raises(lambda: teardown_record(mutated),
                  "mutated int-subclass flag raises")
    mutated = Record("m5", buffer_70="y")
    mutated.buffer_70 = S("y")
    expect_raises(lambda: teardown_record(mutated),
                  "mutated str-subclass token raises")

    # Deleted modelled fields used to crash with raw
    # AttributeError; they must refuse like other malformed
    # spellings. The unread name label stays unread.
    for name in ("flag", "buffer_80", "buffer_70"):
        rec = Record("del", flag=1, buffer_80="x", buffer_70="y")
        delattr(rec, name)
        expect_raises(lambda r=rec: teardown_record(r),
                      "deleted %s raises" % name)
    rec = Record("del-name", flag=1, buffer_80="x")
    del rec.name
    check(teardown_record(rec) == [("condition_variable", "destroy"),
                                   ("delete_array", 0x80, "x")],
          "deleted unread name stays unread")

    print("%d checks pass" % CHECKS[0])




import unittest as _unittest_2045
def _pinned_constants_refused_2045():
    # FIRST_BUFFER_OFFSET rebound to 0x88 moved the first delete[] to an
    # unread offset; FLAG_OFFSET deleted was never read.
    import record_teardown_509c0_115 as mod
    names = ('FLAG_OFFSET', 'SECOND_BUFFER_OFFSET', 'FIRST_BUFFER_OFFSET',
             'CONDITION_VARIABLE_OFFSET', 'MASK64',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.teardown_record(mod.Record('a', flag=1, buffer_80='x', buffer_70='y'))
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
        mod.FIRST_BUFFER_OFFSET = 0x88
        try:
            refused()
        finally:
            mod.FIRST_BUFFER_OFFSET = saved['FIRST_BUFFER_OFFSET']
        del mod.FLAG_OFFSET
        try:
            refused()
        finally:
            mod.FLAG_OFFSET = saved['FLAG_OFFSET']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.teardown_record(mod.Record(
        'a', flag=1, buffer_80='x', buffer_70='y')) == [
        ('condition_variable', 'destroy'),
        ('delete_array', 0x80, 'x'),
        ('delete_array', 0x70, 'y')]
    assert mod.teardown_record(mod.Record('b')) == []
    assert mod.teardown_record(mod.Record(
        'c', buffer_70='y')) == [
        ('delete_array', 0x70, 'y')]



class PinnedConstantsRefused2045(_unittest_2045.TestCase):
    def test_pinned_constants_refused_2045(self):
        _pinned_constants_refused_2045()

if __name__ == "__main__":
    main()
