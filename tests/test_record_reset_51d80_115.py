"""Tests for the node #115 record-reset model
(tools/record_reset_51d80_115.py, RE-001 work item
RE-001-record-reset-51d80-115). Each check counts; the run
prints "<n> checks pass" on success.

Expectations are target-grounded: the record gate byte at +0x00
returns before the object flag is read; a non-zero object flag
at +0x333 returns without build or emit; the proceed path runs
build, then emit with (2, object+0x360, "[%s:755] Ignoring
error %s", "db/db_impl/db_impl.cc", temp pointer), then the
SSO temp disposal, then the record reset (dword at +0x00, word
at +0x04, qword at +0x08), then delete[] of the saved +0x08
pointer only when it was non-null -- all read from the
whole-function excerpt in the packet. What the build and emit
callees do with their arguments is not claimed, so both are
test doubles here.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from record_reset_51d80_115 import (
    EMIT_LEVEL,
    FILE_STRING,
    FORMAT_STRING,
    TempString,
    record_reset,
)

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


def make_obj(flag):
    return {"flag_0x333": flag, "field_0x360": "object-field"}


def make_record(gate, ptr):
    return {"byte_0x00": gate, "ptr_0x08": ptr}


def run(obj, record, temp):
    calls = []
    events = []

    def build(slot, rec):
        calls.append(("build", slot, rec is record))
        return temp

    def emit(level, field, fmt, file, ptr):
        calls.append(("emit", level, field, fmt, file, ptr))

    result = record_reset(obj, record, build, emit, events)
    return result, calls, events


def main():
    check(EMIT_LEVEL == 2, "emit level is 2")
    check(FORMAT_STRING == "[%s:755] Ignoring error %s",
          "emit format string pinned")
    check(FILE_STRING == "db/db_impl/db_impl.cc",
          "emit file string pinned")

    # Record gate zero: early return, flag never read, no calls.
    result, calls, events = run(make_obj(1), make_record(0, "old"),
                                TempString("heap", 5, False))
    check(result == "returned", "gate-zero path returns")
    check(calls == [], "gate-zero path makes no build/emit call")
    check(events == ["early-return: record gate byte zero"],
          "gate-zero path reads nothing else")

    # Flag non-zero: early return after the flag read only.
    result, calls, events = run(make_obj(0xFF), make_record(1, "old"),
                                TempString("heap", 5, False))
    check(calls == [], "flag-set path makes no build/emit call")
    check(events == ["read object flag 0x333",
                     "early-return: object flag non-zero"],
          "flag-set path stops after the flag read")

    # Full heap path: order, emit arguments, cap+1 size, reset.
    record = make_record(1, "old-ptr")
    result, calls, events = run(make_obj(0), record,
                                TempString("heap-ptr", 41, False))
    check(result == "returned", "full path returns")
    check(calls[0][0] == "build" and calls[0][2],
          "build called first with the record")
    check(calls[1] == ("emit", 2, "object+0x360",
                       "[%s:755] Ignoring error %s",
                       "db/db_impl/db_impl.cc", "heap-ptr"),
          "emit called with the pinned five arguments")
    check(events == [
        "read object flag 0x333",
        "build called",
        "emit called",
        "delete temp pointer size 42",
        "record zeroed (+0x00 dword, +0x04 word, +0x08 qword)",
        "delete[] saved +0x08 pointer",
    ], "full heap path event order pinned")
    check(record == {"byte_0x00": 0, "word_0x04": 0, "ptr_0x08": 0},
          "record reset writes exactly the three zeroed slots")

    # Inline temp: no free; null saved pointer: no delete[].
    record = make_record(1, None)
    _r, _c, events = run(make_obj(0), record,
                         TempString("temp+0x10", 15, True))
    check("temp inline: no free" in events, "inline temp frees nothing")
    check(events[-1] == "saved +0x08 pointer null: no delete[]",
          "null saved pointer skips delete[]")
    check(record["ptr_0x08"] == 0, "null-pointer record still zeroed")

    # A saved +0x08 pointer spelled as the plain null qword 0
    # (or 2**64 wrapping to it) skips delete[] like None does.
    for null_ptr in (0, 2**64):
        record = make_record(1, null_ptr)
        _r, _c, events = run(make_obj(0), record,
                             TempString("temp+0x10", 15, True))
        check(events[-1] == "saved +0x08 pointer null: no delete[]",
              "null-qword saved pointer skips delete[]")
        check(record["ptr_0x08"] == 0,
              "null-qword record still zeroed")

    # Cap-0 heap temp deletes with size 1 (cap + 1).
    record = make_record(0x80, "old")
    _r, _c, events = run(make_obj(0), record, TempString("h", 0, False))
    check("delete temp pointer size 1" in events,
          "cap-0 temp deletes size 1")

    # Any non-zero gate byte proceeds.
    for gate in (1, 2, 0xFF):
        record = make_record(gate, None)
        _r, calls, _e = run(make_obj(0), record,
                            TempString("t", 0, True))
        check(calls[0][0] == "build",
              "gate byte %d proceeds to build" % gate)

    # Both gates are single bytes: values whose low byte is zero
    # take the zero arm even when the Python int is non-zero.
    for gate in (0x100, -0x100):
        record = make_record(gate, "old")
        _r, calls, events = run(make_obj(0), record,
                                TempString("t", 0, True))
        check(calls == [] and
              events == ["early-return: record gate byte zero"],
              "gate %#x reads as byte 0 and returns early" % gate)
        check(record["ptr_0x08"] == "old",
              "gate %#x leaves the record untouched" % gate)
    for flag in (0x100, -0x100):
        record = make_record(1, None)
        _r, calls, _e = run(make_obj(flag), record,
                            TempString("t", 0, True))
        check(calls[0][0] == "build",
              "flag %#x reads as byte 0 and proceeds" % flag)
        check(record["byte_0x00"] == 0,
              "flag %#x still resets the record" % flag)
    # Controls: a low byte of 1 keeps the non-zero arm on both gates.
    record = make_record(0x101, None)
    _r, calls, _e = run(make_obj(0), record, TempString("t", 0, True))
    check(calls[0][0] == "build", "gate 0x101 reads as byte 1")
    _r, calls, events = run(make_obj(0x101), make_record(1, "old"),
                            TempString("t", 0, True))
    check(calls == [] and
          events[-1] == "early-return: object flag non-zero",
          "flag 0x101 reads as byte 1 and blocks")

    # Null object or record raises (binary dereferences unconditionally).
    expect_raises(lambda: run(None, make_record(1, None),
                              TempString("t", 0, True)),
                  "null object raises")
    expect_raises(lambda: run(make_obj(0), None,
                              TempString("t", 0, True)),
                  "null record raises")

    # The object is first read at 0x5d51da1, after the record gate
    # at 0x5d51d9c/0x5d51d9f: a zero gate byte returns with a null
    # object, and a non-zero one faults on the flag read.
    for null_obj in (None, 0, 1 << 64):
        record = make_record(0, "old")
        result, calls, events = run(null_obj, record,
                                    TempString("t", 0, True))
        check(result == "returned" and calls == [] and
              events == ["early-return: record gate byte zero"],
              "zero gate never reads a null object")
        check(record == make_record(0, "old"),
              "zero gate with null object leaves the record untouched")
        events = []
        expect_raises(lambda: record_reset(
            null_obj, make_record(1, "old"), None, None, events),
            "null object behind a non-zero gate raises")
        check(events == [], "null object raises before the flag read")
    for null_record in (None, 0, 1 << 64):
        expect_raises(lambda: run(None, null_record,
                                  TempString("t", 0, True)),
                      "null record raises even with a null object")

    # Throwing emit: the landing pad disposes the temp and
    # unwinding resumes; the record reset does not run.
    for temp, disposal in (
            (TempString("heap-ptr", 41, False),
             "delete temp pointer size 42"),
            (TempString("temp+0x10", 15, True),
             "temp inline: no free")):
        record = make_record(1, "old-ptr")
        events = []

        def build_throw(slot, rec, temp=temp):
            return temp

        def emit_throw(level, field, fmt, file, ptr):
            raise RuntimeError("emit failed")

        try:
            record_reset(make_obj(0), record, build_throw,
                         emit_throw, events)
            check("throwing emit propagates", False)
        except RuntimeError:
            check("throwing emit propagates", True)
        check(events == ["read object flag 0x333", "build called",
                         disposal],
              "throwing emit disposes the temp: %s" % disposal)
        check(record == {"byte_0x00": 1, "ptr_0x08": "old-ptr"},
              "throwing emit leaves the record untouched")

    _r, _c, events = run(make_obj(0), make_record(1, None),
                         TempString("h", 2 ** 64 + 5, False))
    check("delete temp pointer size 6" in events,
          "wide temp capacity reads as qword 5")
    _r, _c, events = run(make_obj(0), make_record(1, None),
                         TempString("h", 0xFFFFFFFFFFFFFFFF, False))
    check("delete temp pointer size 0" in events,
          "max temp capacity wraps delete size to zero")
    _r, _c, events = run(make_obj(0), make_record(1, None),
                         TempString("temp+0x10", "bogus", True))
    check("temp inline: no free" in events,
          "inline temp capacity stays unread")
    expect_raises(
        lambda: run(make_obj(0), make_record(1, None),
                    TempString("h", True, False)),
        "bool heap temp capacity accepted")
    expect_raises(
        lambda: run(make_obj(0), make_record(True, None),
                    TempString("t", 0, True)),
        "bool record gate byte accepted")
    expect_raises(
        lambda: run(make_obj(True), make_record(1, None),
                    TempString("t", 0, True)),
        "bool object flag byte accepted")
    _r, calls, events = run(make_obj(True), make_record(0, "old"),
                            TempString("t", 0, True))
    check(calls == [] and
          events == ["early-return: record gate byte zero"],
          "object flag stays unread behind a zero gate")
    record = make_record(1, "old-ptr")
    events = []
    try:
        record_reset(
            make_obj(0), record,
            lambda slot, rec: TempString("h", 2 ** 64 + 41, False),
            lambda *args: (_ for _ in ()).throw(
                RuntimeError("emit failed")),
            events)
    except RuntimeError:
        pass
    check(events[-1] == "delete temp pointer size 42",
          "throwing emit disposes at qword width")
    # Lying subclasses refuse before any event or record write:
    # dict subclasses could spell the flags/saved pointer or
    # swallow the zeroing, a list subclass could swallow the
    # events, and a TempString subclass could spell its inline
    # flag or pointer for emit/disposal.
    class LyingDict(dict):
        def __getitem__(self, key):
            return {"byte_0x00": 1, "flag_0x333": 0,
                    "ptr_0x08": "old-ptr"}[key]
        def __setitem__(self, key, value):
            pass

    class Swallowing(list):
        def append(self, item):
            pass

    class LyingTemp(TempString):
        pass

    good_build = lambda slot, rec: TempString("t", 0, True)
    for bad_obj, bad_record, bad_events in (
            (LyingDict(), make_record(1, "old-ptr"), []),
            (make_obj(0), LyingDict(), []),
            (make_obj(0), make_record(1, "old-ptr"), Swallowing())):
        expect_raises(
            lambda o=bad_obj, r=bad_record, e=bad_events:
            record_reset(o, r, good_build, lambda *a: None, e),
            "lying obj/record/events accepted")
    record = make_record(1, "old-ptr")
    # Each refused call reads the object flag once, so each
    # gets a fresh event list: sharing one list made this
    # check expect one read after two calls and fail on main.
    for bad_build, bad_emit, label in (
            (None, lambda *a: None,
             "non-callable build accepted on the proceed path"),
            (good_build, None,
             "non-callable emit accepted on the proceed path")):
        events = []
        expect_raises(
            lambda b=bad_build, e=bad_emit, ev=events:
            record_reset(make_obj(0), record, b, e, ev),
            label)
        check(record == {"byte_0x00": 1, "ptr_0x08": "old-ptr"}
              and events == ["read object flag 0x333"],
              "non-callable callee refuses before build/emit/reset")
    emit_calls = []
    expect_raises(
        lambda: record_reset(
            make_obj(0), record,
            lambda slot, rec: LyingTemp("t", 0, True),
            lambda *a: emit_calls.append(a), []),
        "lying TempString accepted")
    check(emit_calls == []
          and record == {"byte_0x00": 1, "ptr_0x08": "old-ptr"},
          "lying temp refuses before emit/reset")
    events = []
    check(record_reset(make_obj(0), make_record(0, "old-ptr"),
                       None, None, events) == "returned"
          and events == ["early-return: record gate byte zero"],
          "early-return arm leaves build/emit unread")
    # Missing fields refuse with ValueError before the side
    # effects that depend on them: a missing ptr_0x08 used to
    # crash raw with KeyError after build, emit and disposal.
    for obj, record, label in (
            (make_obj(0), {"ptr_0x08": "old-ptr"}, "missing gate byte"),
            ({"field_0x360": None}, make_record(1, "old-ptr"),
             "missing object flag"),
            (make_obj(0), {"byte_0x00": 1}, "missing saved pointer")):
        events = []
        calls = []
        expect_raises(
            lambda: record_reset(
                obj, record,
                lambda slot, rec: calls.append("build"),
                lambda *a: calls.append("emit"), events),
            label + " accepted")
        check(calls == [] and events in (
            [], ["read object flag 0x333"]),
            label + " refuses before build/emit")
    # BaseException emit unwinds take the same landing pad:
    # the temp is disposed, the record stays untouched, and
    # the identical exception propagates.
    for failure in (KeyboardInterrupt(), SystemExit(3)):
        record = make_record(1, "old-ptr")
        events = []

        def build_base(slot, rec):
            return TempString("heap-ptr", 41, False)

        def emit_base(level, field, fmt, file, ptr, failure=failure):
            raise failure

        try:
            record_reset(make_obj(0), record, build_base,
                         emit_base, events)
            check("base-exception emit propagates", False)
        except BaseException as caught:
            check("base-exception emit propagates",
                  caught is failure)
        check(events == ["read object flag 0x333", "build called",
                         "delete temp pointer size 42"],
              "base-exception emit disposes the temp")
        check(record == {"byte_0x00": 1, "ptr_0x08": "old-ptr"},
              "base-exception emit leaves the record untouched")
    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
