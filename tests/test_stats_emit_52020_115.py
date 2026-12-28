"""Tests for the node #115 statistics-emit model (0x5d52020).

Target-grounded expectations: the null gate, the produce
argument order, the exact emit argument list, the SSO disposal
rule, and the input guards. Run from the repository root:

    python3 tests/test_stats_emit_52020_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from stats_emit_52020_115 import (EMIT_LEVEL, FILE_STRING,
                                  FORMAT_STRING, TempString, stats_emit)

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def _deleted(field):
    temp = TempString("heap-ptr", 7, False)
    del temp.__dict__[field]
    return temp


def run(obj, produce, emit):
    events = []
    result = stats_emit(obj, produce, emit, events)
    return result, events


def main():
    calls = []

    def produce(slot, field):
        calls.append(("produce", slot, field))
        return TempString("heap-ptr", 7, False)

    def emit(level, field_addr, fmt, file, temp_ptr):
        calls.append(("emit", level, field_addr, fmt, file, temp_ptr))

    # 1. Null +0x548 slot: nothing else happens.
    result, events = run({"ptr_0x548": None, "field_0x360": "sink"},
                         produce, emit)
    check("null slot returns", result == "returned")
    check("null slot events", events == ["early-return: +0x548 slot null"])
    check("null slot makes no calls", calls == [])

    # 2. Heap temp: produce, emit, delete with capacity + 1.
    calls.clear()
    result, events = run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
                         produce, emit)
    check("heap path returns", result == "returned")
    check("heap path events",
          events == ["produce called (vtable slot 0xe8)", "emit called",
                     "delete temp pointer size 8"])
    check("produce argument order",
          calls[0] == ("produce", "temp-slot", "field-obj"))
    check("emit argument list",
          calls[1] == ("emit", 1, "object+0x360",
                       "[%s:774] STATISTICS:\n %s",
                       "db/db_impl/db_impl.cc", "heap-ptr"))
    check("emit level constant", EMIT_LEVEL == 1)
    check("emit format constant",
          FORMAT_STRING == "[%s:774] STATISTICS:\n %s")
    check("emit file constant", FILE_STRING == "db/db_impl/db_impl.cc")

    # 3. Inline temp: produce and emit, no delete.
    def produce_inline(slot, field):
        calls.append(("produce-inline", slot, field))
        return TempString("temp+0x10", 99, True)

    calls.clear()
    result, events = run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
                         produce_inline, emit)
    check("inline path events",
          events == ["produce called (vtable slot 0xe8)", "emit called",
                     "temp inline: no free"])
    check("inline capacity ignored",
          all("size 100" not in e for e in events))

    # 4. Heap temp with capacity 0: delete size is 1, not 0.
    def produce_cap0(slot, field):
        return TempString("heap-ptr", 0, False)

    _r, events = run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
                     produce_cap0, emit)
    check("cap-0 delete size 1", events[-1] == "delete temp pointer size 1")

    # 5. Input guards: null object raises, before any call.
    calls.clear()
    try:
        stats_emit(None, produce, emit, [])
        check("null object raises", False)
    except ValueError:
        check("null object raises", True)
    check("null object makes no calls", calls == [])
    # A wide-zero object pointer is the null object too: the
    # modelled ValueError before any call, not a subscript
    # TypeError.
    for null_obj in (0, 1 << 64):
        try:
            stats_emit(null_obj, produce, emit, [])
            check("wide-zero object raises", False)
        except ValueError:
            check("wide-zero object raises", True)
    check("wide-zero object makes no calls", calls == [])

    # 6. Throwing emit: the landing pad disposes the temp
    # and unwinding resumes, for heap and inline temps.
    def emit_throw(level, field_addr, fmt, file, temp_ptr):
        raise RuntimeError("emit failed")

    for produce_fn, disposal in (
            (produce, "delete temp pointer size 8"),
            (produce_inline, "temp inline: no free")):
        events = []
        try:
            stats_emit({"ptr_0x548": "field-obj",
                        "field_0x360": "sink"},
                       produce_fn, emit_throw, events)
            check("throwing emit propagates", False)
        except RuntimeError:
            check("throwing emit propagates", True)
        check("throwing emit disposes the temp: %s" % disposal,
              events == ["produce called (vtable slot 0xe8)",
                         disposal])

    # 6b. BaseException unwinds take the same landing pad: an
    # emit raising KeyboardInterrupt/SystemExit still disposes
    # the heap temp before unwinding resumes.
    for failure in (KeyboardInterrupt(), SystemExit(3)):
        def emit_base(level, field_addr, fmt, file, temp_ptr,
                      failure=failure):
            raise failure

        events = []
        try:
            stats_emit({"ptr_0x548": "field-obj",
                        "field_0x360": "sink"},
                       produce, emit_base, events)
            check("base-exception emit propagates", False)
        except BaseException as caught:
            check("base-exception emit propagates",
                  caught is failure)
        check("base-exception emit disposes the temp",
              events == ["produce called (vtable slot 0xe8)",
                         "delete temp pointer size 8"])

    # 7. Capacity is a qword: wide values wrap, capacity -1 frees
    # size 0, and an inline temp's capacity is never read.
    def produce_wide(slot, field):
        return TempString("heap-ptr", (1 << 64) + 7, False)

    _r, events = run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
                     produce_wide, emit)
    check("wide capacity wraps to delete size 8",
          events[-1] == "delete temp pointer size 8")

    def produce_neg(slot, field):
        return TempString("heap-ptr", -1, False)

    _r, events = run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
                     produce_neg, emit)
    check("capacity -1 wraps to delete size 0",
          events[-1] == "delete temp pointer size 0")

    def produce_inline_bool(slot, field):
        return TempString("temp+0x10", True, True)

    _r, events = run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
                     produce_inline_bool, emit)
    check("inline capacity never read",
          events[-1] == "temp inline: no free")

    for temp, disposal in (
            (TempString("temp+0x10", 99, False),
             "temp inline: no free"),
            (TempString("heap-ptr", 7, True),
             "delete temp pointer size 8"),
            (TempString("heap-ptr", (1 << 64) - 1, False),
             "delete temp pointer size 0")):
        _r, events = run({"ptr_0x548": "field-obj",
                          "field_0x360": "sink"},
                         lambda slot, field, t=temp: t, emit)
        check("disposal by pointer comparison: %s" % disposal,
              events[-1] == disposal)
    calls.clear()
    try:
        run({"ptr_0x548": "field-obj", "field_0x360": "sink"},
            lambda slot, field: TempString("heap-ptr", True, False),
            emit)
        check("bool capacity raises", False)
    except ValueError:
        check("bool capacity raises", True)
    check("capacity is read after emit", len(calls) == 1)

    # 8. The +0x548 slot is a qword pointer, so a plain integer
    # null spelling (0, or 2**64 wrapping to it) takes the same
    # early return as None: no produce, no emit, no disposal.
    for null_field in (0, 2 ** 64):
        calls.clear()
        result, events = run({"ptr_0x548": null_field,
                              "field_0x360": "sink"}, produce, emit)
        check("null qword slot returns: %r" % null_field,
              result == "returned")
        check("null qword slot events: %r" % null_field,
              events == ["early-return: +0x548 slot null"])
        check("null qword slot makes no calls: %r" % null_field,
              calls == [])
    # 9. Lying subclasses refuse before any event or call: a
    # dict subclass could spell the +0x548 slot, a list
    # subclass could swallow the trace, and a TempString
    # subclass could spell its pointer/capacity/slot address.
    class LyingDict(dict):
        def __getitem__(self, key):
            return "field-obj"

    class Swallowing(list):
        def append(self, item):
            pass

    class LyingTemp(TempString):
        pass

    good_obj = {"ptr_0x548": "field-obj", "field_0x360": "sink"}
    for bad_obj, bad_events in ((LyingDict(), []),
                                (good_obj, Swallowing())):
        calls.clear()
        try:
            stats_emit(bad_obj, produce, emit, bad_events)
            check("lying obj/events accepted", False)
        except ValueError:
            check("lying obj/events refused", True)
        check("lying obj/events makes no calls", calls == [])
    for bad_produce, bad_emit in ((None, emit), (produce, None)):
        events = []
        try:
            stats_emit(good_obj, bad_produce, bad_emit, events)
            check("non-callable hook accepted", False)
        except ValueError:
            check("non-callable hook refused", True)
        check("non-callable hook leaves no events", events == [])
    calls.clear()
    events = []
    try:
        stats_emit(good_obj,
                   lambda slot, field: LyingTemp("heap-ptr", 7, False),
                   emit, events)
        check("lying TempString accepted", False)
    except ValueError:
        check("lying TempString refused", True)
    check("lying temp refuses before emit", calls == [] and events == [])
    result, events = run({"ptr_0x548": None, "field_0x360": "sink"},
                         None, None)
    check("null slot leaves hooks unread",
          result == "returned"
          and events == ["early-return: +0x548 slot null"])
    # 10. Pointer qwords read exactly: False/0.0 must not alias
    # a live +0x548 slot (they reached produce before), a wide
    # integer reaches produce/emit masked to 64 bits, and a
    # non-exact temp pointer refuses before emit.
    class IntSub(int):
        pass

    class StrSub(str):
        pass

    for bad_field in (False, True, 0.0, 1.0, IntSub(0), IntSub(5),
                      StrSub("field-obj")):
        calls.clear()
        events = []
        try:
            stats_emit({"ptr_0x548": bad_field,
                        "field_0x360": "sink"},
                       produce, emit, events)
            check("non-exact +0x548 pointer accepted: %r" % (bad_field,),
                  False)
        except ValueError:
            check("non-exact +0x548 pointer refused: %r" % (bad_field,),
                  True)
        check("non-exact +0x548 pointer makes no calls: %r"
              % (bad_field,), calls == [] and events == [])
    calls.clear()
    result, events = run({"ptr_0x548": (1 << 64) + 5,
                          "field_0x360": "sink"}, produce, emit)
    check("wide +0x548 pointer masked for produce",
          calls[0] == ("produce", "temp-slot", 5))
    for bad_pointer in (False, True, 0.0, 1.0, IntSub(5),
                        StrSub("heap-ptr")):
        calls.clear()
        events = []
        try:
            stats_emit(good_obj,
                       lambda slot, field, p=bad_pointer:
                       TempString(p, 7, False),
                       emit, events)
            check("non-exact temp pointer accepted: %r" % (bad_pointer,),
                  False)
        except ValueError:
            check("non-exact temp pointer refused: %r" % (bad_pointer,),
                  True)
        check("non-exact temp pointer refuses before emit: %r"
              % (bad_pointer,), calls == [] and events == [])
    calls.clear()
    result, events = run(
        good_obj,
        lambda slot, field: TempString((1 << 64) + 5, 7, False),
        emit)
    check("wide temp pointer masked for emit",
          calls[0][-1] == 5
          and events[-1] == "delete temp pointer size 8")
    # Decimal/Fraction spellings compare equal to pointer
    # qwords (Decimal(0)/Fraction(0) to null, Decimal(1)/
    # Fraction(1) to 1): like bool/float they must refuse as
    # the +0x548 field and as the temp pointer, with no calls.
    from decimal import Decimal
    from fractions import Fraction
    for bad in (Decimal(0), Decimal(1), Fraction(0, 1),
                Fraction(1, 1)):
        calls.clear()
        events = []
        try:
            stats_emit({"ptr_0x548": bad, "field_0x360": "sink"},
                       produce, emit, events)
            check("Decimal/Fraction +0x548 pointer accepted: %r"
                  % (bad,), False)
        except ValueError:
            check("Decimal/Fraction +0x548 pointer refused: %r"
                  % (bad,), True)
        check("Decimal/Fraction +0x548 pointer makes no calls: %r"
              % (bad,), calls == [] and events == [])
        calls.clear()
        events = []
        try:
            stats_emit(good_obj,
                       lambda slot, field, p=bad:
                       TempString(p, 7, False),
                       emit, events)
            check("Decimal/Fraction temp pointer accepted: %r"
                  % (bad,), False)
        except ValueError:
            check("Decimal/Fraction temp pointer refused: %r"
                  % (bad,), True)
        check("Decimal/Fraction temp pointer refuses before emit: %r"
              % (bad,), calls == [] and events == [])
    # Missing/deleted fields refuse as ValueError, not raw
    # KeyError/AttributeError.
    for name, make_obj, make_produce in [
        ("missing ptr_0x548 slot",
         lambda: {"field_0x360": "sink"}, produce),
        ("deleted temp pointer", lambda: dict(good_obj),
         lambda slot, field: _deleted("pointer")),
        ("deleted temp capacity", lambda: dict(good_obj),
         lambda slot, field: _deleted("capacity")),
    ]:
        calls.clear()
        events = []
        try:
            stats_emit(make_obj(), make_produce, emit, events)
            check("%s accepted" % name, False)
        except ValueError:
            check("%s refused as ValueError" % name, True)
    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
