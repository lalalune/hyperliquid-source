"""Tests for tools/string_dispose_10_115.py, the model of node #115
routine 0x5d507d0. The oracle is the routine's own disposal rule:
ten fields in descending walk order, inline strings freed never,
heap strings freed with size capacity + 1, nothing else touched.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from string_dispose_10_115 import (  # noqa: E402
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
    check(FIELD_OFFSETS == (0x190, 0x170, 0x150, 0x130, 0xD0, 0xB0,
                            0x80, 0x60, 0x20, 0x00),
          "field walk order matches the routine")
    check(len(FIELD_OFFSETS) == 10, "ten string fields")

    # All inline: nothing freed.
    freed = dispose_record_strings(make_record([True] * 10))
    check(freed == [], "all-inline record frees nothing")

    # All heap with distinct capacities: freed in walk order, cap + 1.
    caps = [0, 1, 15, 16, 31, 100, 255, 256, 1023, 4096]
    freed = dispose_record_strings(make_record([False] * 10, caps))
    expected = [("ptr-%#x" % off, cap + 1)
                for off, cap in zip(FIELD_OFFSETS, caps)]
    check(freed == expected, "all-heap freed in order with cap + 1 sizes")

    # Mixed: only heap fields freed, order preserved, inline skipped.
    flags = [False, True, False, True, True, False, True, False, True,
             False]
    caps = [10, 0, 20, 0, 0, 30, 0, 40, 0, 50]
    freed = dispose_record_strings(make_record(flags, caps))
    expected = [("ptr-%#x" % off, cap + 1) for off, cap, flag
                in zip(FIELD_OFFSETS, caps, flags) if not flag]
    check(freed == expected, "mixed record frees only heap fields")

    # Capacity 0 heap string still frees size 1 (cap + 1, not 0).
    freed = dispose_record_strings(make_record([False] + [True] * 9,
                                               [0] + [0] * 9))
    check(freed == [("ptr-0x190", 1)], "cap 0 frees size 1")

    # The routine does not modify the record's slots.
    record = make_record([False] * 10, [7] * 10)
    dispose_record_strings(record)
    check(all(f.capacity == 7 and f.pointer == "ptr-%#x" % off
              for off, f in record.fields.items()),
          "slots unchanged after disposal")

    # First and last fields in walk order are 0x190 and 0x00: the
    # last field is freed by tail jump, same observable effect.
    freed = dispose_record_strings(make_record([True] * 9 + [False],
                                               [0] * 9 + [5]))
    check(freed == [("ptr-0x0", 6)],
          "last field (tail-jump delete) frees cap + 1 too")

    # Model guards (not binary claims).
    expect_raises(ValueError, lambda: Record({}),
                  "record missing fields rejected")
    # Capacity reads at qword width on the heap arm only:
    # (capacity + 1) wraps, inline capacity is never read.
    caps = [(1 << 64) + 7, -1] + [0] * 8
    freed = dispose_record_strings(make_record([False] * 10, caps))
    check(freed[0][1] == 8, "wide heap capacity frees 8")
    check(freed[1][1] == 0, "capacity -1 frees 0")
    freed = dispose_record_strings(
        make_record([True] * 10, [True] * 10))
    check(freed == [], "inline bool capacity unread")
    expect_raises(TypeError,
                  lambda: dispose_record_strings(
                      make_record([False] * 10, ["x"] * 10)),
                  "non-integer heap capacity rejected")

    # Inline is an exact bool: truthy "false" leaked every heap
    # buffer, falsy [] freed an inline SSO buffer.
    for bad in ("false", 1, [], None):
        expect_raises(
            ValueError,
            lambda bad=bad: dispose_record_strings(
                make_record([bad] * 10)),
            "non-bool inline flag rejected")
    check(dispose_record_strings(make_record([True] * 10)) == [],
          "genuine inline still frees nothing")

    # Exact record/field shapes: a foreign field object spelling
    # inline/capacity/pointer, a dict-subclass fields mapping, or
    # an int-subclass capacity must not drive the frees.
    class Foreign:
        inline = False
        capacity = 7
        pointer = "foreign"

    class LyingFields(dict):
        def __getitem__(self, offset):
            return StringField("lying", 7, False)

    class LyingCapacity(int):
        def __and__(self, other):
            return 7

    fields = {off: StringField("p", 0, True) for off in FIELD_OFFSETS}
    fields[FIELD_OFFSETS[0]] = Foreign()
    record = Record(fields)
    expect_raises(ValueError, lambda: dispose_record_strings(record),
                  "foreign field object rejected")
    expect_raises(ValueError, lambda: Record(LyingFields(
        {off: StringField("p", 0, True) for off in FIELD_OFFSETS})),
        "dict-subclass fields rejected")
    expect_raises(TypeError, lambda: dispose_record_strings(
        make_record([False] * 10, [LyingCapacity(0)] * 10)),
        "int-subclass capacity rejected")
    check(dispose_record_strings(make_record([True] * 10)) == [],
          "genuine record still frees nothing")


    # Deleted modelled fields refuse with ValueError, not a raw
    # AttributeError/KeyError; inline capacity/pointer stay unread.
    gone = make_record([False] * 10, [7] * 10)
    del gone.fields
    expect_raises(ValueError, lambda: dispose_record_strings(gone),
                  "deleted fields refused")
    dropped = make_record([False] * 10, [7] * 10)
    del dropped.fields[FIELD_OFFSETS[-1]]
    expect_raises(ValueError, lambda: dispose_record_strings(dropped),
                  "dropped fields entry refused")
    for slot in ("inline", "capacity", "pointer"):
        broken = make_record([False] * 10, [7] * 10)
        delattr(broken.fields[FIELD_OFFSETS[-1]], slot)
        expect_raises(
            ValueError,
            lambda broken=broken: dispose_record_strings(broken),
            "deleted heap %s refused" % slot)
    unread = make_record([True] * 10, [7] * 10)
    del unread.fields[FIELD_OFFSETS[0]].capacity
    del unread.fields[FIELD_OFFSETS[0]].pointer
    check(dispose_record_strings(unread) == [],
          "deleted inline capacity/pointer unread")

    # A str-subclass key hash-equal to a field name is not that
    # field: respelled read fields refuse like deleted ones.
    class _Resp(str):
        pass

    def _respell(obj, field):
        obj.__dict__[_Resp(field)] = obj.__dict__.pop(field)

    respelled = make_record([False] * 10, [7] * 10)
    _respell(respelled, "fields")
    expect_raises(ValueError,
                  lambda: dispose_record_strings(respelled),
                  "respelled fields refused")
    for slot in ("inline", "capacity", "pointer"):
        broken = make_record([False] * 10, [7] * 10)
        _respell(broken.fields[FIELD_OFFSETS[-1]], slot)
        expect_raises(
            ValueError,
            lambda broken=broken: dispose_record_strings(broken),
            "respelled heap %s refused" % slot)
    unread = make_record([True] * 10, [7] * 10)
    _respell(unread.fields[FIELD_OFFSETS[0]], "capacity")
    _respell(unread.fields[FIELD_OFFSETS[0]], "pointer")
    check(dispose_record_strings(unread) == [],
          "respelled inline capacity/pointer unread")
    check(len(dispose_record_strings(
        make_record([False] * 10, [7] * 10))) == 10,
        "exact record still disposes ten heap strings")

    # Only an exact int key is a field offset: float/bool/
    # int-subclass keys hash-equal the offsets, so a bare `in`
    # test spelled all ten fields from keys never stored under
    # those offsets. Refused at construction and, for a fields
    # map respelled afterwards, at disposal.
    class _SubOffset(int):
        pass

    for respell in (lambda off: float(off),
                    lambda off: False if off == 0 else off,
                    _SubOffset):
        expect_raises(
            ValueError,
            lambda respell=respell: Record(
                {respell(off): StringField("p", 7, False)
                 for off in FIELD_OFFSETS}),
            "non-exact offset key rejected")
    mutated = make_record([False] * 10, [7] * 10)
    mutated.fields = {float(off): field
                      for off, field in mutated.fields.items()}
    expect_raises(ValueError,
                  lambda: dispose_record_strings(mutated),
                  "respelled offset keys refused at disposal")
    check(len(dispose_record_strings(
        make_record([False] * 10, [7] * 10))) == 10,
        "exact offset keys still dispose ten heap strings")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
