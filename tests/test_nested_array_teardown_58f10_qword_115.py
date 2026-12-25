"""Native qword / exact-holder checks for nested_array_teardown_58f10_115.

Capacity and buffer_bytes are qwords (masked to 64 bits, exact ints
only), and the holder map must be an exact dict like the element maps
already are: a dict subclass can change its __getitem__ answers
between the first reads and the buffer reload.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from nested_array_teardown_58f10_115 import nested_array_teardown

CHECKS = [0]


def check(cond, label):
    assert cond, label
    CHECKS[0] += 1


def raises(fn, label):
    try:
        fn()
    except (ValueError, TypeError):
        CHECKS[0] += 1
    else:
        raise AssertionError(label)


def holder(**kw):
    h = {"elements": [{"string_alloc": True, "capacity": 5}],
         "begin_nonnull": True, "buffer_bytes": 24}
    h.update(kw)
    return h


def main():
    # In-width behaviour unchanged.
    check(nested_array_teardown(None) == [], "null inner")
    check(nested_array_teardown(1 << 64) == [], "wide zero is null inner")
    check(nested_array_teardown(holder()) == [
        ("free_string", 6), ("free_element", 0x20),
        ("free_buffer", 24), ("free_inner", 0x18)], "plain teardown")
    check(nested_array_teardown(
        {"elements": [], "begin_nonnull": False}) == [("free_inner", 0x18)],
        "empty, null begin")

    # Wide qword spellings wrap at native width.
    ops = nested_array_teardown(holder(
        elements=[{"string_alloc": True, "capacity": (1 << 64) + 5}],
        buffer_bytes=(1 << 64) + 24))
    check(ops[0] == ("free_string", 6), "wide capacity wraps")
    check(("free_buffer", 24) in ops, "wide buffer_bytes wraps")

    # Non-exact qwords refused.
    class EvilInt(int):
        pass

    # Each array slot is a qword pointer (0x5d58f38) tested for zero
    # at 0x5d58f3b: 0 and 2**64 are the skipped null element. Nothing
    # else that is not an element map is.
    for null in (0, 1 << 64, -(1 << 64)):
        check(nested_array_teardown(holder(
            elements=[null, {"string_alloc": False}, null])) == [
                ("free_element", 0x20), ("free_buffer", 24),
                ("free_inner", 0x18)], "null qword element skipped")
    for bad in (False, 0.0, EvilInt(0), 1, (1 << 64) + 1):
        raises(lambda bad=bad: nested_array_teardown(holder(elements=[bad])),
               "non-null or inexact element spelling refused")

    raises(lambda: nested_array_teardown(holder(buffer_bytes=EvilInt(24))),
           "int subclass buffer_bytes refused")
    raises(lambda: nested_array_teardown(holder(buffer_bytes=True)),
           "bool buffer_bytes refused")
    raises(lambda: nested_array_teardown(holder(buffer_bytes=24.0)),
           "float buffer_bytes refused")
    raises(lambda: nested_array_teardown(holder(
        elements=[{"string_alloc": True, "capacity": EvilInt(5)}])),
        "int subclass capacity refused")

    # Holder must be an exact dict, like the element maps.
    class FlipDict(dict):
        def __init__(self):
            super().__init__(holder())
            self.reads = 0

        def __getitem__(self, key):
            if key == "begin_nonnull":
                self.reads += 1
                return self.reads == 1
            return super().__getitem__(key)

    raises(lambda: nested_array_teardown(FlipDict()),
           "dict subclass holder refused")

    class PlainSub(dict):
        pass

    raises(lambda: nested_array_teardown(PlainSub(holder())),
           "plain dict subclass holder refused")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
