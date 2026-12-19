"""Exact-buffer checks for hash_delegate_c3230_115.

The delegate reads [data, data+len) with len a qword in rsi for
lengths 129..240, so the buffer must be an exact bytes-like
object: a wider-element memoryview flattened by bytes() would
spell a length the native routine never saw.
"""
import sys
from array import array
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from hash_delegate_c3230_115 import hash_delegate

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
    data = bytes(range(200))
    # In-contract behaviour unchanged.
    check(hash_delegate(data, 0) == hash_delegate(bytearray(data), 0),
          "bytearray ok")
    check(hash_delegate(data, 0) == hash_delegate(memoryview(data), 0),
          "byte memoryview ok")
    check(hash_delegate(data, (1 << 64) + 7) == hash_delegate(data, 7),
          "seed read at qword width")
    raises(lambda: hash_delegate(b"x" * 128, 0), "len 128 refused")
    raises(lambda: hash_delegate(b"x" * 241, 0), "len 241 refused")
    raises(lambda: hash_delegate(data, True), "bool seed refused")
    raises(lambda: hash_delegate(data, 1.0), "float seed refused")

    class EvilBytes(bytes):
        pass

    class EvilBytearray(bytearray):
        pass

    raises(lambda: hash_delegate(EvilBytes(data), 0),
           "bytes subclass refused")
    raises(lambda: hash_delegate(EvilBytearray(data), 0),
           "bytearray subclass refused")
    # 65 uint16 elements flatten to 130 bytes: inside 129..240 only
    # as a spelling, never as the native length.
    raises(lambda: hash_delegate(memoryview(array("H", [1] * 65)), 0),
           "uint16 memoryview refused")
    raises(lambda: hash_delegate(memoryview(array("I", [1] * 40)), 0),
           "uint32 memoryview refused")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
