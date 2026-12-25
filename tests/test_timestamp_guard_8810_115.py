"""Tests for the node #115 timestamp-guard model (0x5d58810).

Target-grounded expectations: the resolve rule (direct object
vs default-getter vs custom slot), the +0x28 gate, the exact
message assembly, the status builder's ": " join rule, and the
input guards. Run from the repository root:

    python3 tests/test_timestamp_guard_8810_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from timestamp_guard_8810_115 import (
    CODE_INVALID_ARGUMENT, CODE_OK, DEFAULT_GETTER, PREFIX, SUFFIX,
    Status, build_status, timestamp_guard)

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def obj_with(field, calls):
    def describe(o):
        calls.append("describe")
        return {"field_0x28": field}
    return describe


def name_fn(text, calls):
    def name(o):
        calls.append("name")
        return text
    return name


def run(factory, obj, describe, name):
    events = []
    result = timestamp_guard(factory, obj, describe, name, events)
    return result, events


def main():
    # 1. OK path: +0x28 null, no message, name never called.
    calls = []
    result, events = run(None, "obj", obj_with(None, calls),
                         name_fn("db", calls))
    check("ok status", result == Status(CODE_OK, 0, None))
    check("ok code is 0", result.code == 0)
    check("ok message is None", result.msg is None)
    check("ok events",
          events == ["describe called (vtable slot 0x28)",
                     "gate: +0x28 null, OK status"])
    check("ok path never calls name", calls == ["describe"])

    # 2. Error path: exact message assembly.
    calls = []
    result, events = run(None, "obj", obj_with("marker", calls),
                         name_fn("default", calls))
    check("error status",
          result == Status(CODE_INVALID_ARGUMENT, 0,
                           "cannot call this method on column family "
                           "default that enables timestamp"))
    check("error code is 4", result.code == 4)
    check("error events",
          events == ["describe called (vtable slot 0x28)",
                     "gate: +0x28 non-null, building message",
                     "name called (vtable slot 0x10)",
                     "message assembled"])
    check("error path calls describe then name",
          calls == ["describe", "name"])

    # 3. Resolve via the default getter when obj is null.
    calls = []
    factory = {"slot_0x3e8": "default", "field_0x740": "resolved-obj"}
    result, events = run(factory, None, obj_with("marker", calls),
                         name_fn("cf", calls))
    check("default resolve reaches error path",
          result.msg == PREFIX + "cf" + SUFFIX)
    check("default resolve event first",
          events[0] == "resolve: default getter *(factory+0x740)")
    check("default getter constant", DEFAULT_GETTER == 0x5D48510)

    # 4. Resolve via a custom slot when obj is null.
    seen = []
    def custom_slot(f):
        seen.append(f)
        return "custom-obj"
    factory = {"slot_0x3e8": custom_slot, "field_0x740": "ignored"}
    result, events = run(factory, None, obj_with(None, []),
                         name_fn("x", []))
    check("custom slot resolves", result == Status(CODE_OK, 0, None))
    check("custom slot called with factory", seen == [factory])
    check("custom resolve event first",
          events[0] == "resolve: vtable slot 0x3e8 called")

    # 5. Direct object: the factory is never read.
    result, events = run(None, "obj", obj_with(None, []),
                         name_fn("x", []))
    check("direct object ignores null factory",
          result == Status(CODE_OK, 0, None))
    check("direct object events start with describe",
          events[0] == "describe called (vtable slot 0x28)")

    # 6. Null object and null factory raises before any call.
    calls = []
    try:
        timestamp_guard(None, None, obj_with("m", calls),
                        name_fn("x", calls), [])
        check("null factory raises", False)
    except ValueError:
        check("null factory raises", True)
    check("null factory makes no calls", calls == [])

    # 7. Resolve returning null raises.
    factory = {"slot_0x3e8": "default", "field_0x740": None}
    try:
        timestamp_guard(factory, None, obj_with("m", []),
                        name_fn("x", []), [])
        check("null resolved object raises", False)
    except ValueError:
        check("null resolved object raises", True)

    # 8. Null describe result raises.
    try:
        timestamp_guard(None, "obj", lambda o: None,
                        name_fn("x", []), [])
        check("null describe raises", False)
    except ValueError:
        check("null describe raises", True)

    # 8b. A null describe result spelled as a qword zero raises
    # the same ValueError as None (name never called), matching
    # the obj/factory/field_0x28 pointer spellings.
    for null_qword in (0, 1 << 64):
        calls = []
        try:
            timestamp_guard(None, "obj", lambda o: null_qword,
                            name_fn("x", calls), [])
            check("null qword describe raises", False)
        except ValueError:
            check("null qword describe raises", calls == [])

    # 9. Empty name: prefix and suffix sit adjacent.
    result, _ = run(None, "obj", obj_with("m", []), name_fn("", []))
    check("empty name message", result.msg == PREFIX + SUFFIX)
    check("prefix constant",
          PREFIX == "cannot call this method on column family ")
    check("suffix constant", SUFFIX == " that enables timestamp")

    # 10. Long name passes through unchanged.
    long_name = "c" * 300
    result, _ = run(None, "obj", obj_with("m", []),
                    name_fn(long_name, []))
    check("long name message", result.msg == PREFIX + long_name + SUFFIX)

    # 11. Builder ": " join rule with a non-empty second view.
    check("builder joins non-empty second view",
          build_status("first", "second") ==
          Status(CODE_INVALID_ARGUMENT, 0, "first: second"))
    check("builder skips empty second view",
          build_status("first", "") ==
          Status(CODE_INVALID_ARGUMENT, 0, "first"))

    # Native-width pointer spellings: qword-zero +0x28 takes the
    # OK gate arm (name never called), a zero object pointer
    # resolves through the factory, and the default-getter slot
    # may be spelled by its address. Bool pointers are refused.
    events = []
    result = timestamp_guard(
        None, {"id": "obj"},
        lambda o: {"field_0x28": 1 << 64},
        lambda o: (_ for _ in ()).throw(AssertionError("name called")),
        events)
    check("wide-zero field_0x28 gate OK",
          result == Status(CODE_OK, 0, None))
    events = []
    result = timestamp_guard(
        {"slot_0x3e8": DEFAULT_GETTER, "field_0x740": {"id": "resolved"}},
        0, lambda o: {"field_0x28": 0},
        lambda o: "unused", events)
    check("zero obj resolves via default getter address",
          result == Status(CODE_OK, 0, None)
          and events[0].startswith("resolve: default"))
    try:
        timestamp_guard(None, {"id": "obj"},
                        lambda o: {"field_0x28": True},
                        lambda o: "unused", [])
        check("bool field_0x28 refused", False)
    except ValueError:
        check("bool field_0x28 refused", True)
    # Wide spelling of the default-getter address is the
    # same qword slot: resolves through field_0x740.
    events = []
    result = timestamp_guard(
        {"slot_0x3e8": DEFAULT_GETTER + (1 << 64),
         "field_0x740": {"id": "resolved"}},
        0, lambda o: {"field_0x28": 0}, lambda o: "unused",
        events)
    check("wide default getter address resolves",
          result == Status(CODE_OK, 0, None)
          and events[0].startswith("resolve: default"))
    check("status bytes masked",
          Status(0x104, 0x100, None) == Status(4, 0, None))

    test_view_and_slot_shapes_refused()
    test_status_msg_exact_text_or_none()
    print("%d checks pass" % len(CHECKS))



def test_view_and_slot_shapes_refused():
    # Builder views are exact strings: None/falsy non-strings do
    # not alias the empty view or the OK no-message spelling.
    for view1, view2 in ((None, ""), ("first", 0), ("first", []),
                         ("first", b"second"), (b"first", "")):
        try:
            build_status(view1, view2)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "expected ValueError for views %r %r" % (view1, view2))
    assert build_status("first", "") == Status(
        CODE_INVALID_ARGUMENT, 0, "first")
    # A non-string family name refuses instead of TypeError.
    try:
        run(None, "obj", obj_with("m", []), name_fn(b"db", []))
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for bytes name")
    # A non-callable, non-default slot refuses; describe/events
    # shapes refuse before any event is appended.
    events = []
    try:
        timestamp_guard({"slot_0x3e8": 0x1234, "field_0x740": "o"},
                        None, obj_with(None, []), name_fn("x", []), events)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for stray slot")
    assert events == []
    # An __eq__-lying or str-subclass slot must not spell the
    # default getter, and float/int-subclass pointer spellings
    # must not alias the null qword.
    class EqDefault:
        def __eq__(self, other):
            return True
    class SubStr(str):
        pass
    class SubInt(int):
        pass
    for bad_slot in (EqDefault(), SubStr("default")):
        events = []
        try:
            timestamp_guard({"slot_0x3e8": bad_slot,
                             "field_0x740": "o"},
                            None, obj_with(None, []),
                            name_fn("x", []), events)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for lying slot")
        assert events == []
    for bad_obj in (0.0, SubInt(0)):
        events = []
        try:
            timestamp_guard(None, bad_obj, obj_with(None, []),
                            name_fn("x", []), events)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for bad obj")
        assert events == []
    events = []
    try:
        timestamp_guard(None, "obj", "not-callable", name_fn("x", []), events)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for describe")
    assert events == []
    test_decimal_fraction_complex_pointer_spellings_refuse()


def test_status_msg_exact_text_or_none():
    # Status.msg is exact text or None: non-string spellings and
    # str subclasses refuse instead of aliasing the message slot.
    class SubStr(str):
        pass
    for bad in (123, b"x", [], True, SubStr("x")):
        try:
            Status(CODE_INVALID_ARGUMENT, 0, bad)
        except ValueError:
            pass
        else:
            raise AssertionError("bad msg accepted: %r" % (bad,))
    assert Status(CODE_OK, 0, None).msg is None
    assert Status(CODE_INVALID_ARGUMENT, 0, "x").msg == "x"


def test_decimal_fraction_complex_pointer_spellings_refuse():
    # Decimal/Fraction/complex spellings compare equal to the
    # integer pointer they alias exactly as floats do, and a
    # zero spelling is not the null qword: Decimal(0) obj used
    # to pass as a live object (describe called on it) and a
    # Decimal(0) field_0x28 took the non-null error arm instead
    # of refusing like 0.0.
    from decimal import Decimal
    from fractions import Fraction

    for bad in (Decimal(0), Fraction(0), complex(0),
                Decimal(1), Fraction(1), 1 + 0j):
        events = []
        try:
            timestamp_guard(None, bad, obj_with(None, []),
                            name_fn("x", []), events)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "numeric obj spelling accepted: %r" % (bad,))
        assert events == []
        # The same spelling at the +0x28 gate refuses too.
        events = []
        try:
            timestamp_guard(None, "obj", obj_with(bad, []),
                            name_fn("x", []), events)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "numeric gate spelling accepted: %r" % (bad,))
    # Exact int/str/None controls are unchanged.
    result, events = run(None, "obj", obj_with(0, []),
                         name_fn("x", []))
    assert result == Status(CODE_OK, 0, None)


if __name__ == "__main__":
    main()
