#!/usr/bin/env python3
"""Tests for the exact-buffer gate in tools/tracer_helper115.py.

_checked_bytes must refuse spellings that are not a caller's byte
span: an int (zero-filled bytes), a list/tuple of ints, and
bytes/bytearray subclasses spelling contents through
__bytes__/__buffer__, while exact bytes, bytearray and contiguous
memoryview inputs keep working.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracer_helper115 as m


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


import unittest as _unittest_2145
def _pinned_constants_refused_2145():
    # K_CORRUPTION rebound to 0 reported a malformed version as OK;
    # MAGIC deleted was never read by the version parser.
    import tracer_helper115 as mod
    names = ('MAX_STRING_SIZE', 'MAGIC', 'K_OK', 'K_CORRUPTION',
             'K_INCOMPLETE', 'MSG_VERSION_FORMAT',
             'MSG_VERSION_FORMAT_NOPERIOD', 'MSG_DECODE_TRACE_FAILED',
             'MSG_INCORRECT_HEADER', 'MSG_INCORRECT_MAGIC', 'HEADER_TYPE',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.parse_version_str(b'1.0.0')
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.K_CORRUPTION = 0
        try:
            refused()
        finally:
            mod.K_CORRUPTION = saved['K_CORRUPTION']
        del mod.MAGIC
        try:
            refused()
        finally:
            mod.MAGIC = saved['MAGIC']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    status, version = mod.parse_version_str(b'1.0.0')
    assert status.ok() and version == 100
    status, version = mod.parse_version_str(b'1')
    assert status.code == 2 and version is None
    assert status.message == \
        b'Corrupted trace file. Incorrect version format.'



class PinnedConstantsRefused2145(_unittest_2145.TestCase):
    def test_pinned_constants_refused_2145(self):
        _pinned_constants_refused_2145()
