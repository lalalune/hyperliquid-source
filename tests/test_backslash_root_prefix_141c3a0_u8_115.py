"""Native u8 width checks for backslash_root_prefix_141c3a0_115.

The routine reads single bytes (cmpb $0x5c / cmpb $0xc0), so the
continuation guard must mask to u8 and refuse non-exact ints, and
the buffer must be an exact bytes-like object.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from backslash_root_prefix_141c3a0_115 import (
    backslash_root_prefix,
    _is_continuation,
    _signed8,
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
    check(_is_continuation(0x80) is True, "0x80 continuation")
    check(_is_continuation(0xBF) is True, "0xbf continuation")
    check(_is_continuation(0x3A) is False, "colon boundary")
    check(_signed8(0x80) == -128, "signed8 0x80")
    check(backslash_root_prefix(b"C:\\") is True, "drive root")
    check(backslash_root_prefix(b"\\abc") is True, "leading backslash")
    check(backslash_root_prefix(bytearray(b"C:\\")) is True, "bytearray ok")
    check(backslash_root_prefix(memoryview(b"C:\\")) is True, "memoryview ok")

    # Wide spellings read at native u8 width.
    check(_is_continuation(0x180) is True, "0x180 reads as 0x80")
    check(_is_continuation(0x1BF) is True, "0x1bf reads as 0xbf")
    check(_is_continuation(0x13A) is False, "0x13a reads as colon")
    check(_signed8(0x1FF) == -1, "0x1ff reads as 0xff")
    check(_signed8(-1) == -1, "-1 reads as 0xff")

    # Non-exact ints refused.
    raises(lambda: _is_continuation(True), "bool refused")
    raises(lambda: _is_continuation(128.0), "float refused")
    raises(lambda: _signed8(0.0), "float signed8 refused")

    class EvilInt(int):
        pass

    raises(lambda: _is_continuation(EvilInt(0x80)), "int subclass refused")

    class EvilBytes(bytes):
        pass

    raises(lambda: backslash_root_prefix(EvilBytes(b"C:\\")),
           "bytes subclass refused")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
