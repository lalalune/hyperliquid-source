"""Tests for tools/record_init_50930_115.py, the model of node #115
routine 0x5d50930. The oracle is the routine's own write table:
nineteen constant writes, six untouched ranges inside 0x00..0x100,
no calls, and rax left holding 0x00ffffffffffffff at ret.
"""

import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from record_init_50930_115 import (  # noqa: E402
    RECORD_SIZE, RETURN_RAX, UNTOUCHED, WRITES, initialize_record)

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


def read(record, offset, width):
    fmt = {1: "<B", 2: "<H", 4: "<I", 8: "<Q"}[width]
    return struct.unpack_from(fmt, record, offset)[0]


def main():
    check(RECORD_SIZE == 0x100, "record footprint is 0x100 bytes")
    check(len(WRITES) == 19, "nineteen writes")
    check(RETURN_RAX == 0x00FFFFFFFFFFFFFF, "return rax is the +0x60 constant")

    # A record pre-filled with a sentinel keeps the sentinel exactly
    # on every untouched byte and receives every written constant.
    record = bytearray(b"\xAB" * RECORD_SIZE)
    rax = initialize_record(record)
    check(rax == RETURN_RAX, "rax holds 0x00ffffffffffffff at ret")
    for offset, width, value in WRITES:
        if width == 16:
            check(record[offset:offset + 16] == b"\x00" * 16,
                  "16-byte zero block at %#x" % offset)
        else:
            check(read(record, offset, width) == value,
                  "write at %#x is %#x" % (offset, value))
    for start, stop in UNTOUCHED:
        check(record[start:stop] == b"\xAB" * (stop - start),
              "untouched range %#x..%#x preserved" % (start, stop))

    # The three non-zero constants are the record's pinned shape.
    record = bytearray(RECORD_SIZE)
    initialize_record(record)
    check(read(record, 0x0C, 4) == 4, "+0x0c dword is 4")
    check(read(record, 0x50, 2) == 0x100, "+0x50 word is 0x100")
    check(read(record, 0x60, 8) == 0x00FFFFFFFFFFFFFF,
          "+0x60 qword is 0x00ffffffffffffff")
    check(record[0x50] == 0, "+0x50 low byte is 0")

    # Second initialization is idempotent on an already-initialized
    # record, and a longer buffer keeps its tail untouched.
    before = bytes(record)
    initialize_record(record)
    check(bytes(record) == before, "re-initialization is idempotent")
    long_record = bytearray(b"\xCD" * 0x140)
    initialize_record(long_record)
    check(long_record[0x100:] == b"\xCD" * 0x40,
          "nothing written past 0x100")

    # Model guards (not binary claims).
    expect_raises(ValueError, lambda: initialize_record(bytearray(0x80)),
                  "short buffer rejected")
    expect_raises(TypeError, lambda: initialize_record(bytes(RECORD_SIZE)),
                  "immutable buffer rejected")

    # A bytearray subclass must not alias the length gate or the
    # 16-byte slice writes: __len__ could claim 0x100 over a short
    # buffer, and __setitem__ could swallow the zero blocks while
    # pack_into writes the rest, returning rax over a half-written
    # record.
    class AliasedLen(bytearray):
        def __len__(self):
            return RECORD_SIZE

    class SwallowingWrites(bytearray):
        def __setitem__(self, key, value):
            pass

    expect_raises(TypeError,
                  lambda: initialize_record(AliasedLen(0x80)),
                  "subclass aliasing __len__ rejected")
    aliased = SwallowingWrites(b"\xAB" * RECORD_SIZE)
    expect_raises(TypeError, lambda: initialize_record(aliased),
                  "subclass aliasing __setitem__ rejected")
    check(bytes(aliased) == b"\xAB" * RECORD_SIZE,
          "rejected subclass record left untouched")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()


def test_tampered_write_table_refused_1945():
    # A rebound WRITES wrote constants the routine never
    # writes, a shrunken RECORD_SIZE let a short buffer take
    # partial writes, and a rebound RETURN_RAX lied about rax.
    import record_init_50930_115 as subject
    saved = (subject.WRITES, subject.RECORD_SIZE, subject.RETURN_RAX)
    try:
        for name, bad in (("WRITES", ((0x00, 8, 0x4141),)),
                          ("RECORD_SIZE", 0),
                          ("RETURN_RAX", 0)):
            setattr(subject, name, bad)
            record = bytearray(b"\xAB" * 0x100)
            try:
                subject.initialize_record(record)
            except ValueError:
                pass
            else:
                raise AssertionError("tampered %s accepted" % name)
            assert bytes(record) == b"\xAB" * 0x100
            setattr(subject, name, saved[("WRITES", "RECORD_SIZE",
                                          "RETURN_RAX").index(name)])
    finally:
        subject.WRITES, subject.RECORD_SIZE, subject.RETURN_RAX = saved
    record = bytearray(b"\xAB" * 0x100)
    assert subject.initialize_record(record) == 0x00FFFFFFFFFFFFFF
    assert record[0x0C:0x10] == b"\x04\x00\x00\x00"
    assert record[0x0B] == 0xAB
