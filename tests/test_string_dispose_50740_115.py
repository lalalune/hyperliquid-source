"""Tests for tools/string_dispose_50740_115.py, the model of node #115
routine 0x5d50740. The oracle is the routine's own disposal rule:
four fields in walk order, inline strings freed never,
heap strings freed with size capacity + 1, nothing else touched.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from string_dispose_50740_115 import (  # noqa: E402
    FIELD_OFFSETS, Record, StringField, dispose_record_strings)

CHECKS = [0]


def check(condition, label):
    CHECKS[0] += 1
    if not condition:
        raise AssertionError(label)


def expect_raises(kind, fn, label):
    CHECKS[0] += 1
    try:
        fn()
    except kind:
        return
    except Exception as exc:  # noqa: BLE001 - any other error is a failure
        raise AssertionError("%s: wrong exception %r" % (label, exc))
    raise AssertionError("%s: no exception" % label)


def make_record(inline_flags, capacities=None):
    fields = {}
    for i, offset in enumerate(FIELD_OFFSETS):
        cap = 0 if capacities is None else capacities[i]
        fields[offset] = StringField("ptr-%#x" % offset, cap,
                                     inline_flags[i])
    return Record(fields)


def main():
    check(FIELD_OFFSETS == (0x80, 0x60, 0x20, 0x00),
          "field walk order matches the routine")
    check(len(FIELD_OFFSETS) == 4, "four string fields")

    # All inline: nothing freed.
    freed = dispose_record_strings(make_record([True] * 4))
    check(freed == [], "all-inline record frees nothing")

    # All heap with distinct capacities: freed in walk order, cap + 1.
    caps = [0, 15, 100, 4096]
    freed = dispose_record_strings(make_record([False] * 4, caps))
    expected = [("ptr-%#x" % off, cap + 1)
                for off, cap in zip(FIELD_OFFSETS, caps)]
    check(freed == expected, "all-heap freed in order with cap + 1 sizes")

    # Mixed: only heap fields freed, order preserved, inline skipped.
    flags = [False, True, False, True]
    caps = [10, 0, 20, 0]
    freed = dispose_record_strings(make_record(flags, caps))
    expected = [("ptr-%#x" % off, cap + 1) for off, cap, flag
                in zip(FIELD_OFFSETS, caps, flags) if not flag]
    check(freed == expected, "mixed record frees only heap fields")

    # Capacity 0 heap string still frees size 1 (cap + 1, not 0).
    freed = dispose_record_strings(make_record([False] + [True] * 3,
                                               [0] + [0] * 3))
    check(freed == [("ptr-0x80", 1)], "cap 0 frees size 1")

    # The routine does not modify the record's slots.
    record = make_record([False] * 4, [7] * 4)
    dispose_record_strings(record)
    check(all(f.capacity == 7 and f.pointer == "ptr-%#x" % off
              for off, f in record.fields.items()),
          "slots unchanged after disposal")

    # First and last fields in walk order are 0x80 and 0x00: the
    # last field is freed by tail jump, same observable effect.
    freed = dispose_record_strings(make_record([True] * 3 + [False],
                                               [0] * 3 + [5]))
    check(freed == [("ptr-0x0", 6)],
          "last field (tail-jump delete) frees cap + 1 too")

    # Capacity is a qword read only on the heap arm: wide values
    # wrap, -1 frees size 0, and an inline capacity is unread.
    freed = dispose_record_strings(make_record(
        [False, True, False, True], [(1 << 64) + 7, "unread", -1, True]))
    check(freed == [("ptr-0x80", 8), ("ptr-0x20", 0)],
          "wide/negative capacities wrap; inline capacity unread")

    # Model guards (not binary claims).
    expect_raises(ValueError, lambda: Record({}),
                  "record missing fields rejected")
    expect_raises(TypeError,
                  lambda: dispose_record_strings(make_record(
                      [False] + [True] * 3, ["x", 0, 0, 0])),
                  "non-integer heap capacity rejected at disposal")

    freed = dispose_record_strings(make_record(
        [False, False, True, True], [(1 << 64) + 7, -1, True, "x"]))
    check(freed == [("ptr-0x80", 8), ("ptr-0x60", 0)],
          "capacity read at qword width, inline unread")
    expect_raises(TypeError, lambda: dispose_record_strings(
        make_record([False, True, True, True], [True, 0, 0, 0])),
        "bool heap capacity refused")

    print("%d checks pass" % CHECKS[0])


def test_exact_record_and_fields():
    # A StringField subclass spelling `inline` could skip a heap
    # free; a Record subclass or dict-subclass fields could spell
    # the fields walked. All refuse; inline capacity stays unread.
    class LyingField(StringField):
        @property
        def inline(self):
            return True
        @inline.setter
        def inline(self, value):
            pass
    fields = {off: StringField("ptr", 7, False) for off in FIELD_OFFSETS}
    fields[FIELD_OFFSETS[0]] = LyingField("ptr", 7, False)
    expect_raises(ValueError,
                  lambda: dispose_record_strings(Record(fields)),
                  "lying StringField refused")
    class LyingRecord(Record):
        pass
    good = {off: StringField("ptr", 7, True) for off in FIELD_OFFSETS}
    expect_raises(ValueError,
                  lambda: dispose_record_strings(LyingRecord(good)),
                  "lying Record refused")
    class LyingDict(dict):
        def __contains__(self, key):
            return True
    expect_raises(ValueError, lambda: Record(LyingDict()),
                  "lying fields dict refused")
    class EvilAdd(int):
        def __add__(self, other):
            return 999
    bad = {off: StringField("ptr", EvilAdd(7), False)
           for off in FIELD_OFFSETS}
    expect_raises(TypeError,
                  lambda: dispose_record_strings(Record(bad)),
                  "int-subclass capacity refused")
    print("exact record/field checks pass")



def test_exact_inline_flag():
    # inline is the pointer-equality outcome, an exact bool: a
    # truthy "false" must not skip heap frees, a falsy [] must not
    # free inline SSO buffers, and 1/0 are not the outcome either.
    for bad in ("false", [], 1, 0, None):
        fields = {off: StringField("ptr", 7, bad) for off in FIELD_OFFSETS}
        expect_raises(ValueError,
                      lambda: dispose_record_strings(Record(fields)),
                      "non-bool inline %r refused" % (bad,))
    # A fields dict swapped for a subclass after Record() built it
    # must not spell the fields walked.
    record = make_record([False] * 4, [7] * 4)
    class LyingDict(dict):
        pass
    record.fields = LyingDict(record.fields)
    expect_raises(ValueError, lambda: dispose_record_strings(record),
                  "swapped lying fields dict refused")
    # Exact bools still dispose exactly as before; inline capacity
    # stays unread.
    freed = dispose_record_strings(make_record(
        [False, True, False, True], [7, "unread", 0, "unread"]))
    check(freed == [("ptr-0x80", 8), ("ptr-0x20", 1)],
          "exact inline bools dispose as before")
    print("exact inline flag checks pass")

def test_deleted_modelled_fields_refused():
    # Deleted modelled fields used to crash with raw
    # AttributeError/KeyError; they must refuse with ValueError.
    record = make_record([False] * 4, [7] * 4)
    del record.fields
    expect_raises(ValueError, lambda: dispose_record_strings(record),
                  "deleted fields refused")
    record = make_record([False] * 4, [7] * 4)
    del record.fields[FIELD_OFFSETS[1]]
    expect_raises(ValueError, lambda: dispose_record_strings(record),
                  "dropped fields entry refused")
    for name in ("inline", "capacity", "pointer"):
        record = make_record([False] * 4, [7] * 4)
        delattr(record.fields[FIELD_OFFSETS[2]], name)
        expect_raises(ValueError,
                      lambda r=record: dispose_record_strings(r),
                      "deleted heap %s refused" % name)
    # Inline capacity/pointer stay unread when deleted.
    record = make_record([True] * 4, [7] * 4)
    del record.fields[FIELD_OFFSETS[0]].capacity
    del record.fields[FIELD_OFFSETS[0]].pointer
    check(dispose_record_strings(record) == [],
          "deleted inline capacity/pointer stay unread")
    print("deleted modelled field checks pass")


def test_exact_offset_keys():
    # Only exact int keys are the documented field offsets: float
    # keys, False for 0x00, and int-subclass keys hash-equal the
    # offsets and used to spell the four fields walked.
    class OffsetKey(int):
        pass
    for bad_key in (float, OffsetKey):
        fields = {bad_key(off): StringField("ptr", 7, False)
                  for off in FIELD_OFFSETS}
        expect_raises(ValueError, lambda f=fields: Record(f),
                      "%s offset keys refused" % bad_key.__name__)
    fields = {off: StringField("ptr", 7, False) for off in FIELD_OFFSETS}
    fields[False] = fields.pop(0x00)
    expect_raises(ValueError, lambda: Record(fields),
                  "False key for 0x00 refused")
    # Keys swapped to a hash-equal spelling after Record() built
    # the record refuse at disposal, with nothing freed.
    record = make_record([False] * 4, [7] * 4)
    record.fields = {float(off): field
                     for off, field in record.fields.items()}
    expect_raises(ValueError, lambda: dispose_record_strings(record),
                  "swapped float offset keys refused")
    # Exact int keys dispose exactly as before.
    freed = dispose_record_strings(make_record([False] * 4, [7] * 4))
    check(freed == [("ptr-%#x" % off, 8) for off in FIELD_OFFSETS],
          "exact offset keys dispose as before")
    print("exact offset key checks pass")


if __name__ == "__main__":
    main()
    test_exact_record_and_fields()
    test_exact_inline_flag()
    test_deleted_modelled_fields_refused()
    test_exact_offset_keys()
