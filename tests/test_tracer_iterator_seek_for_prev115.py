#!/usr/bin/env python3
"""Tests for the exact-buffer gate in tools/tracer_iterator_seek_for_prev115.py.

_checked_bytes must refuse spellings that are not a caller's byte
span: an int (zero-filled bytes), a list/tuple of ints, and
bytes/bytearray subclasses spelling contents through
__bytes__/__buffer__, while exact bytes, bytearray and contiguous
memoryview inputs keep working.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracer_iterator_seek_for_prev115 as m


class _LyingBytes(bytes):
    def __bytes__(self):
        return b"LIED"


class _LyingBytearray(bytearray):
    def __bytes__(self):
        return b"LIED"


def test_refuses_non_buffer_spellings():
    for value in (5, [65, 66], (65, 66), _LyingBytes(b"real"),
                  _LyingBytearray(b"real"), "ab"):
        try:
            m._checked_bytes(value, "key")
        except ValueError:
            continue
        raise AssertionError("accepted %r" % (value,))


def test_refuses_strided_view():
    try:
        m._checked_bytes(memoryview(b"abcdef")[::2], "key")
    except ValueError:
        return
    raise AssertionError("accepted strided view")


def test_accepts_exact_buffers():
    assert m._checked_bytes(b"abc", "key") == b"abc"
    assert m._checked_bytes(bytearray(b"abc"), "key") == b"abc"
    assert m._checked_bytes(memoryview(b"abc"), "key") == b"abc"
