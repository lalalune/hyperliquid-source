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
import byte_getter_51c20_115 as subject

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

    # Exact vector type only: a bytearray subclass whose __bool__
    # lies returned the default byte for a non-empty vector, and
    # one whose __getitem__ lies returned a byte that is not in
    # the vector. Refuse both at construction and after mutation.
    class LyingVector(bytearray):
        def __bool__(self):
            return False

        def __getitem__(self, index):
            return 0x99

    expect_raises(lambda: ByteSource(0, 0, LyingVector(b"\x41"), 0x77),
                  "subclass vector raises at construction")
    src = ByteSource(0, 0, b"\x41", 0x77)
    src.vector = LyingVector(b"\x41")
    expect_raises(lambda: byte_getter(src),
                  "mutated subclass vector raises")
    check(byte_getter(ByteSource(0, 0, bytearray(b"\x41"), 0x77)) == 0x41,
          "exact bytearray vector still reads its first byte")

    # Exact source only: a ByteSource subclass spelling its
    # fields through properties returned a byte that is in
    # neither the vector nor the default slot.
    class LyingSource(ByteSource):
        @property
        def flag(self):
            return 0

        @flag.setter
        def flag(self, value):
            pass

        @property
        def vector(self):
            return b"\x99"

        @vector.setter
        def vector(self, value):
            pass

    expect_raises(lambda: byte_getter(LyingSource(1, 0, b"\x41", 0x77)),
                  "subclass source raises")
    check(byte_getter(ByteSource(1, 0, b"\x41", 0x77)) == 0,
          "exact source still reads the selector arm")

    # Deleted modelled fields refuse with ValueError on the arm
    # that reads them, instead of crashing raw with
    # AttributeError; fields on unread arms stay unread.
    src = ByteSource(0, 0, b"\x41", 0x99)
    del src.flag
    expect_raises(lambda: byte_getter(src), "deleted flag raises")
    src = ByteSource(1, 0, b"\x41", 0x99)
    del src.selector
    expect_raises(lambda: byte_getter(src),
                  "deleted selector raises on flag 1")
    src = ByteSource(0, 0, b"\x41", 0x99)
    del src.vector
    expect_raises(lambda: byte_getter(src), "deleted vector raises")
    src = ByteSource(0, 0, b"", 0x99)
    del src.default
    expect_raises(lambda: byte_getter(src),
                  "deleted default raises on empty vector")
    src = ByteSource(0, 0, b"\x41", 0x99)
    del src.selector
    check(byte_getter(src) == 0x41,
          "deleted selector unread when flag is not 1")
    src = ByteSource(1, 0, b"\x41", 0x99)
    del src.vector
    del src.default
    check(byte_getter(src) == 0,
          "deleted vector/default unread on non-negative selector")
    src = ByteSource(0, 0, b"\x41", 0x99)
    del src.default
    check(byte_getter(src) == 0x41,
          "deleted default unread on non-empty vector")
    check(byte_getter(ByteSource(0, 0, b"\x41", 0x99)) == 0x41,
          "intact source still returns first vector byte")

    # A str-subclass key hash-equal to a field name is not that
    # field: respelled read fields refuse like deleted ones,
    # respelled unread fields stay unread.
    class _Resp(str):
        pass

    def _respell(obj, field):
        obj.__dict__[_Resp(field)] = obj.__dict__.pop(field)

    for _field_name, _args in (("flag", (0, 0, b"\x41", 0x99)),
                               ("selector", (1, -1, b"\x41", 0x99)),
                               ("vector", (0, 0, b"\x41", 0x99)),
                               ("default", (0, 0, b"", 0x99))):
        src = ByteSource(*_args)
        _respell(src, _field_name)
        expect_raises(lambda src=src: byte_getter(src),
                      "respelled %s refused" % _field_name)
    src = ByteSource(0, 0, b"\x41", 0x99)
    _respell(src, "selector")
    check(byte_getter(src) == 0x41,
          "respelled selector unread when flag is not 1")
    src = ByteSource(1, 0, b"\x41", 0x99)
    _respell(src, "vector")
    _respell(src, "default")
    check(byte_getter(src) == 0,
          "respelled vector/default unread on non-negative selector")
    src = ByteSource(0, 0, b"\x41", 0x99)
    _respell(src, "default")
    check(byte_getter(src) == 0x41,
          "respelled default unread on non-empty vector")
    check(byte_getter(ByteSource(1, -1, b"", 0x99)) == 0x99,
          "exact source still returns default byte")


    # Deleted module fields refuse with ValueError before reading,
    # instead of crashing raw with NameError.
    _src = ByteSource(0, 0, b"\x41", 0x99)
    for _field_name, _call in (
            ("_byte", lambda: ByteSource(0, 0, b"\x41", 0x99)),
            ("_selector", lambda: ByteSource(0, 0, b"\x41", 0x99)),
            ("ByteSource", lambda: byte_getter(_src)),
            ("_field", lambda: byte_getter(_src)),
            ("_vector_or_default", lambda: byte_getter(_src))):
        _saved = getattr(subject, _field_name)
        delattr(subject, _field_name)
        try:
            expect_raises(_call, "deleted module field %s refused" % _field_name)
        finally:
            setattr(subject, _field_name, _saved)
    check(byte_getter(_src) == 0x41, "intact module still returns first vector byte")

    # A bytearray assigned after construction aliases an
    # external buffer (construction itself stores a bytes
    # copy): clearing it flipped the getter to the default
    # arm without the modelled vector changing.
    src = ByteSource(0, 0, b"\x41", 0x99)
    _alias = bytearray(b"\x41")
    src.vector = _alias
    expect_raises(lambda: byte_getter(src),
                  "aliased bytearray vector raises")
    _alias.clear()
    expect_raises(lambda: byte_getter(src),
                  "cleared aliased vector still raises")
    src = ByteSource(1, 0, b"\x41", 0x99)
    src.vector = bytearray(b"\x42")
    check(byte_getter(src) == 0,
          "aliased vector unread on non-negative selector")
    src = ByteSource(0, 0, bytearray(b"\x41"), 0x99)
    check(byte_getter(src) == 0x41,
          "bytearray at construction still copies and reads")

    # Tampered layout/range constants refused (0215):
    # SELECTOR_OFFSET=0 / DEFAULT_OFFSET=0 still returned
    # the byte as if read at +0x100 / +0x153, and
    # INT32_MAX=0 still spelled the selector range.
    _src0215 = ByteSource(0, 0, b"\x41", 0x99)
    _names0215 = ('FLAG_OFFSET', 'SELECTOR_OFFSET',
                  'VECTOR_BEGIN_OFFSET', 'VECTOR_END_OFFSET',
                  'DEFAULT_OFFSET', 'INT32_MIN', 'INT32_MAX')
    _saved0215 = {name: getattr(subject, name)
                  for name in _names0215}
    try:
        for _field0215 in _names0215:
            setattr(subject, _field0215, 0x777)
            expect_raises(lambda: byte_getter(_src0215),
                          "tampered %s refused 0215" % _field0215)
            expect_raises(lambda: ByteSource(0, 0, b"\x41", 0x99),
                          "tampered %s refused at build 0215"
                          % _field0215)
            setattr(subject, _field0215, _saved0215[_field0215])
    finally:
        for _name0215, _value0215 in _saved0215.items():
            setattr(subject, _name0215, _value0215)
    check(byte_getter(_src0215) == 0x41,
          "intact layout constants still return first byte 0215")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
