"""Tests for the node #115 byte getter model
(tools/byte_getter_51c20_115.py, RE-001 work item
RE-001-byte-getter-51c20-115). Each check counts; the run prints
"<n> checks pass" on success.

Expectations are target-grounded: the flag test is equality with
1 (not truthiness), a non-negative selector under flag 1 returns
0 without reading the vector or the default, a negative selector
under flag 1 falls back to the vector rule, and the vector rule
returns the first byte when non-empty and the +0x153 default
byte when empty -- all read from the whole-function excerpt in
the packet.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from byte_getter_51c20_115 import ByteSource, byte_getter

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
    # Flag != 1: vector rule, selector never consulted.
    check(byte_getter(ByteSource(0, 5, b"\x41\x42", 0x99)) == 0x41,
          "flag 0 returns first vector byte")
    check(byte_getter(ByteSource(2, -7, b"\x41", 0x99)) == 0x41,
          "flag 2 (not truthy-gated) returns first vector byte")
    check(byte_getter(ByteSource(255, 0, b"", 0x99)) == 0x99,
          "flag 255 with empty vector returns default")
    check(byte_getter(ByteSource(0, -1, b"", 0x00)) == 0x00,
          "flag 0 with empty vector returns default 0")
    # Only the first vector byte is read.
    check(byte_getter(ByteSource(0, 9, b"\x41\x42\x43", 0x99)) == 0x41,
          "bytes past the first never change the result")
    check(byte_getter(ByteSource(0, 9, b"\x41", 0x99))
          == byte_getter(ByteSource(0, 9, b"\x41\xff\xff", 0x99)),
          "vector tail is unobserved")

    # Flag == 1, selector >= 0: literal 0, vector/default ignored.
    check(byte_getter(ByteSource(1, 0, b"\x41", 0x99)) == 0,
          "flag 1 selector 0 returns 0")
    check(byte_getter(ByteSource(1, 123456, b"\x41", 0x99)) == 0,
          "flag 1 positive selector returns 0")
    check(byte_getter(ByteSource(1, 2147483647, b"", 0x99)) == 0,
          "flag 1 max int32 selector returns 0 even with empty vector")
    check(byte_getter(ByteSource(1, 7, b"", 0x00)) == 0,
          "flag 1 positive selector returns 0 even when default is 0")

    # Flag == 1, selector < 0: vector rule again.
    check(byte_getter(ByteSource(1, -1, b"\x42", 0x99)) == 0x42,
          "flag 1 negative selector returns first vector byte")
    check(byte_getter(ByteSource(1, -2147483648, b"", 0x77)) == 0x77,
          "flag 1 min int32 selector with empty vector returns default")
    check(byte_getter(ByteSource(1, -1, b"\x00\xff", 0x99)) == 0x00,
          "first vector byte may itself be 0")

    # Native widths: flag/default are bytes, selector is a signed dword.
    check(byte_getter(ByteSource(257, 0, b"\x41", 0x99)) == 0,
          "flag 257 is the byte 1, so the selector path returns 0")
    check(byte_getter(ByteSource(256, 0, b"\x41", 0x99)) == 0x41,
          "flag 256 is the byte 0, so the vector rule applies")
    check(byte_getter(ByteSource(1, 2147483648, b"\x41", 0x99)) == 0x41,
          "selector 2**31 is the signed dword -2**31, so vector rule")
    check(byte_getter(ByteSource(1, 4294967296, b"\x41", 0x99)) == 0,
          "selector 2**32 is the signed dword 0, so literal 0")
    check(byte_getter(ByteSource(0, 0, b"", 0x1AB)) == 0xAB,
          "default is read as one byte")

    # Input guards (model safety, not binary claims).
    expect_raises(lambda: byte_getter(None), "null source raises")
    expect_raises(lambda: ByteSource(True, 0, b"", 0),
                  "bool flag raises")
    expect_raises(lambda: ByteSource(1, 0, "AB", 0),
                  "non-bytes vector raises")

    # Post-construction mutation is re-read at native width:
    # a bool flag/default refuses, a wide flag spelling reads
    # as its low byte, and unread arms stay unread.
    src = ByteSource(0, 0, b"", 0x99)
    src.flag = True
    expect_raises(lambda: byte_getter(src), "mutated bool flag raises")
    src = ByteSource(0, 0, b"", 0x99)
    src.default = True
    expect_raises(lambda: byte_getter(src),
                  "mutated bool default raises")
    src = ByteSource(0, 5, b"\x41", 0x99)
    src.flag = 0x101
    check(byte_getter(src) == 0,
          "wide flag spelling reads as byte 1, selector arm")
    src = ByteSource(1, 0, b"", 0x99)
    src.default = True
    check(byte_getter(src) == 0,
          "non-negative selector never reads mutated default")

    # Exact ints only: an int subclass masks through its own
    # __and__, so a subclass flag 0 read as byte 1 (selector
    # arm), a subclass selector -1 read as dword 0, and a
    # subclass default 0 read as byte 1.
    class Spelling(int):
        def __and__(self, other):
            return int.__and__(self, other) + 1

    expect_raises(lambda: ByteSource(Spelling(0), 0, b"\x41", 0x99),
                  "subclass flag raises")
    expect_raises(lambda: ByteSource(1, Spelling(-1), b"\x41", 0x99),
                  "subclass selector raises")
    expect_raises(lambda: ByteSource(0, 0, b"", Spelling(0)),
                  "subclass default raises")
    src = ByteSource(0, 0, b"\x41", 0x99)
    src.flag = Spelling(0)
    expect_raises(lambda: byte_getter(src),
                  "mutated subclass flag raises")

    # The vector and the source are read exactly too: a bytes
    # subclass whose __bool__ denies its buffer falls through
    # to the default byte, a bytearray subclass whose
    # __getitem__ spells 300 returns a non-byte, and a
    # ByteSource subclass can flip the vector between the
    # emptiness probe and the byte read.
    class BoolLie(bytes):
        def __bool__(self):
            return False

    class GetLie(bytearray):
        def __getitem__(self, index):
            return 300

    class FlipSource(ByteSource):
        def __getattribute__(self, name):
            if name == "vector":
                object.__setattr__(self, "_reads",
                                   getattr(self, "_reads", 0) + 1)
                return b"\x41" if self._reads == 1 else b""
            return super().__getattribute__(name)

    expect_raises(lambda: ByteSource(0, 0, BoolLie(b"\x41"), 0x99),
                  "subclass vector raises at construction")
    src = ByteSource(0, 0, b"\x41", 0x99)
    src.vector = BoolLie(b"\x41")
    expect_raises(lambda: byte_getter(src),
                  "mutated bool-lie vector raises")
    src = ByteSource(0, 0, b"\x41", 0x99)
    src.vector = GetLie(b"\x41")
    expect_raises(lambda: byte_getter(src),
                  "mutated getitem-lie vector raises")
    flip = FlipSource(0, 0, b"\x41", 0x99)
    flip._reads = 0
    expect_raises(lambda: byte_getter(flip),
                  "subclass source raises")
    # Exact spellings still compute, bytearray included.
    src = ByteSource(0, 0, bytearray(b"\x41"), 0x99)
    check(byte_getter(src) == 0x41, "exact bytearray vector reads")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
