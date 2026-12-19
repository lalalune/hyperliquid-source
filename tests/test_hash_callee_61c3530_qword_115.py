"""Native qword width checks for hash_callee_61c3530_115.

The length arrives in rsi (a qword), so delegate_target must mask
to 64 bits and refuse non-exact ints, and the data buffer must be
an exact bytes-like object.
"""
import sys
from array import array
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from hash_callee_61c3530_115 import (
    DELEGATE_LONG,
    DELEGATE_MID,
    delegate_target,
    hash_callee,
)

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


def main():
    # In-width behaviour unchanged.
    check(delegate_target(0) is None, "len 0 in-window")
    check(delegate_target(128) is None, "len 128 in-window")
    check(delegate_target(129) == DELEGATE_MID, "len 129 mid")
    check(delegate_target(240) == DELEGATE_MID, "len 240 mid")
    check(delegate_target(241) == DELEGATE_LONG, "len 241 long")
    check(hash_callee(b"abc", 0) == hash_callee(bytearray(b"abc"), 0),
          "bytearray ok")
    check(hash_callee(b"abc", 0) == hash_callee(memoryview(b"abc"), 0),
          "byte memoryview ok")

    # Wide spellings read at native qword width.
    check(delegate_target((1 << 64) + 100) is None,
          "2**64+100 reads as len 100")
    check(delegate_target((1 << 64) + 129) == DELEGATE_MID,
          "2**64+129 reads as len 129")
    check(delegate_target(-1) == DELEGATE_LONG,
          "-1 reads as the max qword")
    check(delegate_target(-(1 << 64) + 100) is None,
          "-(2**64)+100 reads as len 100")

    # Non-exact ints refused.
    raises(lambda: delegate_target(True), "bool refused")
    raises(lambda: delegate_target(100.0), "float refused")

    class EvilInt(int):
        pass

    raises(lambda: delegate_target(EvilInt(100)), "int subclass refused")

    class EvilBytes(bytes):
        pass

    raises(lambda: hash_callee(EvilBytes(b"abc"), 0),
           "bytes subclass refused")
    raises(lambda: hash_callee(memoryview(array("H", [1, 2, 3])), 0),
           "uint16 memoryview refused")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
