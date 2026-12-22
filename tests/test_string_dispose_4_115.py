"""Tests for tools/string_dispose_4_115.py, the model of node #115
routine 0x5d506b0. The oracle is the routine's own disposal rule:
four fields in walk order, inline strings freed never,
heap strings freed with size capacity + 1, nothing else touched.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from string_dispose_4_115 import (  # noqa: E402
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
    check(FIELD_OFFSETS == (0xF8, 0xD8, 0x48, 0x28),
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
    check(freed == [("ptr-0xf8", 1)], "cap 0 frees size 1")

    # The routine does not modify the record's slots.
    record = make_record([False] * 4, [7] * 4)
    dispose_record_strings(record)
    check(all(f.capacity == 7 and f.pointer == "ptr-%#x" % off
              for off, f in record.fields.items()),
          "slots unchanged after disposal")

    # First and last fields in walk order are 0xf8 and 0x28: the
    # last field is freed by tail jump, same observable effect.
    freed = dispose_record_strings(make_record([True] * 3 + [False],
                                               [0] * 3 + [5]))
    check(freed == [("ptr-0x28", 6)],
          "last field (tail-jump delete) frees cap + 1 too")

    # Model guards (not binary claims).
    expect_raises(ValueError, lambda: Record({}),
                  "record missing fields rejected")
    # Capacity reads at qword width on the heap arm only:
    # (capacity + 1) wraps, inline capacity is never read.
    caps = [(1 << 64) + 7, -1] + [0] * 2
    freed = dispose_record_strings(make_record([False] * 4, caps))
    check(freed[0][1] == 8, "wide heap capacity frees 8")
    check(freed[1][1] == 0, "capacity -1 frees 0")
    freed = dispose_record_strings(
        make_record([True] * 4, [True] * 4))
    check(freed == [], "inline bool capacity unread")
    expect_raises(TypeError,
                  lambda: dispose_record_strings(
                      make_record([False] * 4, ["x"] * 4)),
                  "non-integer heap capacity rejected")

    # Exact shapes: lying Record/fields/StringField subclasses
    # could spell an inline string over a heap one or invent
    # the pointer/capacity; an int subclass could invent the
    # capacity through __and__.
    class LyingDict(dict):
        def __contains__(self, key):
            return True
        def __getitem__(self, key):
            return StringField("ptr", 7, True)

    class LyingField(StringField):
        @property
        def inline(self):
            return True
        @inline.setter
        def inline(self, value):
            pass

    class EvilAnd(int):
        def __and__(self, other):
            return 999
        __rand__ = __and__

    expect_raises(ValueError, lambda: Record(LyingDict()),
                  "lying fields dict rejected")
    lying = make_record([False] * 4, [7] * 4)
    lying.fields[FIELD_OFFSETS[-1]] = LyingField("ptr", 7, False)
    expect_raises(ValueError, lambda: dispose_record_strings(lying),
                  "lying StringField rejected")
    bad_inline = make_record([False] * 4, [7] * 4)
    bad_inline.fields[FIELD_OFFSETS[0]].inline = 0
    expect_raises(ValueError, lambda: dispose_record_strings(bad_inline),
                  "non-bool inline rejected")
    expect_raises(TypeError,
                  lambda: dispose_record_strings(
                      make_record([False] * 4, [EvilAnd(7)] * 4)),
                  "int-subclass heap capacity rejected")


    # Deleted modelled fields refuse with ValueError, not a raw
    # AttributeError/KeyError; inline capacity/pointer stay unread.
    gone = make_record([False] * 4, [7] * 4)
    del gone.fields
    expect_raises(ValueError, lambda: dispose_record_strings(gone),
                  "deleted fields refused")
    dropped = make_record([False] * 4, [7] * 4)
    del dropped.fields[FIELD_OFFSETS[-1]]
    expect_raises(ValueError, lambda: dispose_record_strings(dropped),
                  "dropped fields entry refused")
    for slot in ("inline", "capacity", "pointer"):
        broken = make_record([False] * 4, [7] * 4)
        delattr(broken.fields[FIELD_OFFSETS[-1]], slot)
        expect_raises(
            ValueError,
            lambda broken=broken: dispose_record_strings(broken),
            "deleted heap %s refused" % slot)
    unread = make_record([True] * 4, [7] * 4)
    del unread.fields[FIELD_OFFSETS[0]].capacity
    del unread.fields[FIELD_OFFSETS[0]].pointer
    check(dispose_record_strings(unread) == [],
          "deleted inline capacity/pointer unread")

    # Offset keys must be exact ints: float and int-subclass keys
    # compare/hash equal to the native offsets but are not them,
    # at construction and after mutating a valid record's fields.
    class OffsetKey(int):
        pass

    for alias in (float, OffsetKey):
        aliased = {alias(offset): StringField("ptr", 7, False)
                   for offset in FIELD_OFFSETS}
        expect_raises(ValueError, lambda aliased=aliased: Record(aliased),
                      "non-exact offset key rejected")
        mutated = make_record([False] * 4, [7] * 4)
        mutated.fields = aliased
        expect_raises(ValueError,
                      lambda mutated=mutated: dispose_record_strings(mutated),
                      "mutated non-exact offset key rejected")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
