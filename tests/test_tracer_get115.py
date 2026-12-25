#!/usr/bin/env python3
"""Tests for the exact-buffer gate in tools/tracer_get115.py.

_checked_bytes must refuse spellings that are not a caller's byte
span: an int (zero-filled bytes), a list/tuple of ints, and
bytes/bytearray subclasses spelling contents through
__bytes__/__buffer__, while exact bytes, bytearray and contiguous
memoryview inputs keep working.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import tracer_get115 as m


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


class _LyingInt(int):
    def __and__(self, other):
        return 0


def _refuses(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("accepted wrong-typed native word")


def test_refuses_bool_and_int_subclass_words():
    for bad in (True, _LyingInt(5), "5", 5.0, None):
        _refuses(lambda bad=bad: m.Status(bad))
        _refuses(lambda bad=bad: m.Trace(timestamp=bad))
        _refuses(lambda bad=bad: m.Trace(type_=bad))
        _refuses(lambda bad=bad: m.Trace(payload_map=bad))
        _refuses(lambda bad=bad: m.put_fixed64(b"", bad))
        _refuses(lambda bad=bad: m.put_fixed32(b"", bad))
        _refuses(lambda bad=bad: m.build_get_payload(bad, b"k"))
        _refuses(lambda bad=bad: m.FakeClock(bad))
        _refuses(lambda bad=bad: m.FakeWriter(file_size=bad))
        _refuses(lambda bad=bad: m.Tracer(m.FakeClock(0),
                                          skip_flags=bad))
        tracer = m.Tracer(m.FakeClock(0), writer=m.FakeWriter())
        _refuses(lambda bad=bad: tracer.should_skip_trace(bad))


def test_refuses_mutated_trace_fields_and_payload_spellings():
    trace = m.Trace(timestamp=1, type_=4, payload=b"ab")
    trace.timestamp = True
    _refuses(lambda: m.encode_trace(trace))
    trace.timestamp = 1
    trace.type = _LyingInt(4)
    _refuses(lambda: m.encode_trace(trace))
    for bad in (5, [65], "ab", _LyingBytes(b"real")):
        _refuses(lambda bad=bad: m.put_fixed32(bad, 1))
        _refuses(lambda bad=bad: m.put_length_prefixed_slice(bad, b"k"))


def test_exact_words_keep_native_width_wrap():
    trace = m.Trace(timestamp=-1, type_=0x104, payload_map=-1,
                    payload=b"ab")
    assert trace.timestamp == (1 << 64) - 1
    assert trace.type == 4
    assert trace.payload_map == (1 << 64) - 1
    assert m.put_fixed32(b"", -1) == b"\xff\xff\xff\xff"
    assert m.put_fixed64(b"", 12) == b"\x0c" + b"\x00" * 7
    assert m.build_get_payload(1, b"k").hex() == \
        "0c0000000000000001000000016b"
    assert m.encode_trace(m.Trace(1, 4, 12, b"ab")).hex() == \
        "010000000000000004020000006162"
    assert m.Status(2, b"x") == m.Status(2, b"x")
    assert m.Status(2, b"x") != m.Status(0)
