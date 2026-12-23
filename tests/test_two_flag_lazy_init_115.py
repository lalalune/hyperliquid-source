"""Tests for tools/two_flag_lazy_init_115.py (node #115 two-flag
lazy-init variant 0x605e8a0 with its callback 0x606a890 and wrapper
0x605e8f0).

Run with pytest, or directly: ``python3 tests/test_two_flag_lazy_init_115.py``
prints ALL TESTS PASSED when every check passes.
"""

import json
from decimal import Decimal
from fractions import Fraction
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from two_flag_lazy_init_115 import callback, variant_init, wrapper

PACKET_DIR = Path(__file__).resolve().parents[1] / "research" / \
    "work-items" / "RE-001-two-flag-lazy-init-115"


def make_holder(flag10=0, flag11=0, inner=None, cb_arg=30):
    if inner is None:
        inner = {"first": "obj", "field20": 0, "field10": 100}
    return {"inner": inner, "cb_arg": cb_arg,
            "flag10": flag10, "flag11": flag11}


def lazy_init_stub(calls):
    """Stand-in for 0x605e860 as mapped by #2244: records the call
    and sets flag10, mirroring its documented contract."""

    def fn(holder):
        calls.append("lazy_init")
        holder["flag10"] = 1

    return fn


def callback_recorder(calls):
    def on_170(obj):
        calls.append("on_170")

    def delegate(obj):
        calls.append("delegate")

    def fn(inner, amount):
        calls.append(("callback", amount))
        callback(inner, amount, on_170, delegate)

    return fn


def test_first_init_can_supply_the_second_flag_and_replace_inner():
    original = {"first": None, "field20": 0}
    replacement = {"first": "live"}
    holder = {"inner": original, "flag10": 256, "cb_arg": 8}
    calls = []

    def initialize(obj):
        calls.append("first")
        obj.update(inner=replacement, flag11=256)

    def record(inner, amount):
        assert inner is replacement
        calls.append((amount, holder["flag11"]))

    variant_init(holder, initialize, record)
    assert calls == ["first", (8, 256)]
    assert holder["flag11"] == 1


def test_null_after_first_init_skips_second_flag():
    holder = {"inner": {}, "flag10": 0}
    calls = []
    variant_init(holder, lambda state: state.update(inner=None),
                 lambda *args: calls.append(args))
    assert not calls and "flag11" not in holder


def test_flag10_zero_calls_lazy_init_then_flag11():
    calls = []
    holder = make_holder(flag10=0)
    variant_init(holder, lazy_init_stub(calls),
                 callback_recorder(calls))
    assert calls[0] == "lazy_init", calls
    assert ("callback", 30) in calls, calls
    assert holder["flag10"] == 1 and holder["flag11"] == 1


def test_flag10_nonzero_skips_lazy_init_but_runs_flag11():
    calls = []
    holder = make_holder(flag10=1)
    variant_init(holder, lazy_init_stub(calls),
                 callback_recorder(calls))
    assert "lazy_init" not in calls, calls
    assert ("callback", 30) in calls, calls
    assert holder["flag11"] == 1


def test_inner_none_returns_flag11_untouched():
    for flag10 in (0, 1):
        calls = []
        holder = make_holder(flag10=flag10)
        holder["inner"] = None
        variant_init(holder, lazy_init_stub(calls),
                     callback_recorder(calls))
        assert holder["flag11"] == 0, holder
        assert not any(isinstance(c, tuple) for c in calls), calls


def test_flag11_nonzero_returns_callback_not_called():
    calls = []
    holder = make_holder(flag10=1, flag11=1)
    variant_init(holder, lazy_init_stub(calls),
                 callback_recorder(calls))
    assert not any(isinstance(c, tuple) for c in calls), calls
    assert holder["flag11"] == 1


def test_callback_skipped_but_flag11_set():
    calls = []
    inner = {"first": None, "field20": 0, "field10": 50}
    holder = make_holder(flag10=1, inner=inner)
    variant_init(holder, lazy_init_stub(calls),
                 callback_recorder(calls))
    assert not any(isinstance(c, tuple) for c in calls), calls
    assert holder["flag11"] == 1
    assert inner["field10"] == 50


def test_callback_via_field20_without_first():
    calls = []
    inner = {"first": None, "field20": 7, "field10": 50}
    holder = make_holder(flag10=1, inner=inner)
    variant_init(holder, lazy_init_stub(calls),
                 callback_recorder(calls))
    assert ("callback", 30) in calls, calls
    assert holder["flag11"] == 1


def test_callback_field20_arm_calls_on_170_no_sub():
    calls = []
    obj = {"first": "x", "field20": 3, "field10": 100}
    callback(obj, 30, lambda o: calls.append("on_170"),
             lambda o: calls.append("delegate"))
    assert calls == ["on_170", "delegate"], calls
    assert obj["field10"] == 100


def test_callback_null_first_skips_sub_but_delegates():
    calls = []
    obj = {"first": None, "field20": 0, "field10": 100}
    callback(obj, 30, lambda o: calls.append("on_170"),
             lambda o: calls.append("delegate"))
    assert calls == ["delegate"], calls
    assert obj["field10"] == 100


def test_callback_subtract_wraps_and_delegates():
    calls = []
    obj = {"first": "x", "field20": 0, "field10": 5}
    callback(obj, 9, lambda o: calls.append("on_170"),
             lambda o: calls.append("delegate"))
    assert calls == ["delegate"], calls
    assert obj["field10"] == (5 - 9) & ((1 << 64) - 1)


def test_field20_qword_wrap_skips_callback_but_sets_flag11():
    # cmpq $0x0,0x20(%rdi) at 0x605e8c8: field20 == 2**64 is zero at
    # native qword width, so with [inner] == 0 the callback is skipped
    # (je 0x605e8d8) and only flag11 is set.
    calls = []
    inner = {"first": None, "field20": 1 << 64, "field10": 50}
    holder = make_holder(flag10=1, inner=inner)
    variant_init(holder, lazy_init_stub(calls),
                 callback_recorder(calls))
    assert not any(isinstance(c, tuple) for c in calls), calls
    assert holder["flag11"] == 1
    assert inner["field10"] == 50


def test_callback_field20_qword_wrap_subtracts():
    # cmpq $0x0,0x20(%rdi) at 0x606a895: field20 == 2**64 takes the
    # zero arm (je 0x606a8b0), so the lock sub at +0x10 runs and
    # on_170 is not called; (2**64) + 7 stays nonzero at qword width.
    calls = []
    obj = {"first": "x", "field20": 1 << 64, "field10": 100}
    callback(obj, 30, lambda o: calls.append("on_170"),
             lambda o: calls.append("delegate"))
    assert calls == ["delegate"], calls
    assert obj["field10"] == 70
    calls = []
    obj = {"first": "x", "field20": (1 << 64) + 7, "field10": 100}
    callback(obj, 30, lambda o: calls.append("on_170"),
             lambda o: calls.append("delegate"))
    assert calls == ["on_170", "delegate"], calls
    assert obj["field10"] == 100


def test_wrapper_forwards_holder():
    calls = []
    holder = make_holder(flag10=0)
    wrapper(holder, lazy_init_stub(calls), callback_recorder(calls))
    assert calls[0] == "lazy_init", calls
    assert holder["flag11"] == 1


def test_flag_native_byte_width():
    # flag10/flag11 are bytes: 256 reads as 0, 257 as 1, -1 as 0xff.
    calls = []
    holder = make_holder(flag10=256, flag11=256)
    variant_init(holder, lazy_init_stub(calls), callback_recorder(calls))
    assert calls[0] == "lazy_init" and holder["flag11"] == 1, calls
    calls = []
    holder = make_holder(flag10=-1, flag11=257)
    variant_init(holder, lazy_init_stub(calls), callback_recorder(calls))
    assert calls == [] and holder["flag11"] == 257, calls
    try:
        variant_init(make_holder(flag10=True), lazy_init_stub([]),
                     callback_recorder([]))
    except ValueError:
        pass
    else:
        raise AssertionError("bool flag not rejected")


def test_packet_checks():
    records = json.loads((PACKET_DIR / "records.json").read_text())
    assert records["task_id"] == "RE-001"
    assert records["artifact_sha256"] == \
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    assert [w["name"] for w in records["windows"]] == \
        ["variant", "wrapper", "callback"]
    assert len(records["caller_records"]) == 5
    for name in ("function_0x605e8a0.txt", "function_0x605e8f0.txt",
                 "function_0x606a890.txt", "frames.txt",
                 "relocations.txt", "verify.py", "census.py",
                 "export_excerpts.py", "MANIFEST.sha256", "README.md"):
        assert (PACKET_DIR / name).exists(), name


def test_unread_fields_and_exact_ints():
    # Unread arms must not consult malformed fields: flag11 set skips
    # field20/cb_arg; a skipped callback skips cb_arg; [inner] non-null
    # skips the variant's field20 read; the callback's on_170 and
    # null-first arms skip field10/amount.
    calls = []
    holder = make_holder(flag10=1, flag11=1, cb_arg="bad",
                         inner={"first": None, "field20": "bad",
                                "field10": "bad"})
    variant_init(holder, lazy_init_stub(calls), callback_recorder(calls))
    assert calls == [] and holder["flag11"] == 1
    holder = make_holder(flag10=1, cb_arg=True,
                         inner={"first": None, "field20": 0,
                                "field10": 50})
    variant_init(holder, lazy_init_stub(calls), callback_recorder(calls))
    assert calls == [] and holder["flag11"] == 1
    holder = make_holder(flag10=1, cb_arg=(1 << 64) + 30,
                         inner={"first": "live", "field20": "bad",
                                "field10": 100})
    variant_init(holder, lazy_init_stub(calls),
                 lambda inner, amount: calls.append(amount))
    assert calls == [30] and holder["flag11"] == 1
    calls = []
    obj = {"first": "x", "field20": 3, "field10": "bad"}
    callback(obj, "bad", lambda o: calls.append("on_170"),
             lambda o: calls.append("delegate"))
    assert calls == ["on_170", "delegate"] and obj["field10"] == "bad"
    calls = []
    obj = {"first": None, "field20": 0, "field10": True}
    callback(obj, 1.0, lambda o: calls.append("on_170"),
             lambda o: calls.append("delegate"))
    assert calls == ["delegate"] and obj["field10"] is True
    # Fields actually read are exact integers: bool/float/string/None
    # are refused with ValueError, not aliased or TypeError.
    bad_calls = [
        lambda: callback({"first": "x", "field20": True,
                          "field10": 1}, 1, lambda o: None,
                         lambda o: None),
        lambda: callback({"first": "x", "field20": 0,
                          "field10": 1.0}, 1, lambda o: None,
                         lambda o: None),
        lambda: callback({"first": "x", "field20": 0,
                          "field10": 1}, "1", lambda o: None,
                         lambda o: None),
        lambda: variant_init(
            make_holder(flag10=1, inner={"first": None,
                                         "field20": None,
                                         "field10": 1}),
            lazy_init_stub([]), callback_recorder([])),
        lambda: variant_init(
            make_holder(flag10=1, cb_arg=False,
                        inner={"first": "live", "field20": 0,
                               "field10": 1}),
            lazy_init_stub([]), callback_recorder([])),
    ]
    for fn in bad_calls:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("malformed read field accepted")



def test_pointer_slots_read_at_qword_width():
    # Wide-zero inner: returns before flag11 is read.
    holder = {"inner": 1 << 64, "cb_arg": True,
              "flag10": 1, "flag11": True}
    calls = []
    variant_init(holder, lazy_init_stub(calls),
                 lambda inner, arg: calls.append("cb"))
    assert calls == []
    # Wide-zero first with zero field20: callback skipped, flag11 set.
    holder = make_holder(flag10=1, flag11=0,
                         inner={"first": 1 << 64, "field20": 0,
                                "field10": 100})
    calls = []
    variant_init(holder, lazy_init_stub(calls),
                 lambda inner, arg: calls.append("cb"))
    assert calls == [] and holder["flag11"] == 1
    # Callback: wide-zero first skips the subtract, still delegates.
    obj = {"first": 1 << 64, "field20": 0, "field10": 100}
    seen = []
    callback(obj, True, lambda o: seen.append("170"),
             lambda o: seen.append("delegate"))
    assert obj["field10"] == 100 and seen == ["delegate"]

def test_callees_checked_before_any_store_or_call():
    # A non-callable delegate must refuse before the subtract, not
    # crash with TypeError after field10 was already decremented.
    obj = {"first": object(), "field20": 0, "field10": 100}
    try:
        callback(obj, 5, lambda o: None, 123)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable delegate accepted")
    assert obj["field10"] == 100
    # A non-callable on_170/delegate on the field20 arm: neither
    # callee runs.
    seen = []
    obj = {"first": None, "field20": 1, "field10": 100}
    try:
        callback(obj, 5, 123, lambda o: seen.append("delegate"))
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable on_170 accepted")
    assert seen == []
    # Non-callable lazy_init / callback_fn refuse with ValueError;
    # flag11 is not set when the callback is refused.
    holder = {"inner": {"first": object(), "field20": 0,
                        "field10": 0},
              "cb_arg": 1, "flag10": 0, "flag11": 0}
    try:
        variant_init(holder, 123, lambda i, a: None)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable lazy_init accepted")
    holder["flag10"] = 1
    try:
        variant_init(holder, lambda h: None, 123)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable callback_fn accepted")
    assert holder["flag11"] == 0
    # A lying dict-subclass holder is not the plain state dict.
    class Lying(dict):
        def __getitem__(self, key):
            return 0

    try:
        variant_init(Lying(holder), lambda h: None, lambda i, a: None)
    except ValueError:
        pass
    else:
        raise AssertionError("lying holder subclass accepted")


def test_pointer_slots_refuse_numeric_spellings():
    # Pointer slots are qwords or object tokens: a float/complex
    # spelling or an int subclass is neither. 0.0 and an
    # int-subclass 0 compare as the null qword yet were read as a
    # live pointer, so the callback subtracted from field10 and
    # the variant invoked the callback on a null [inner] slot.
    class Zero(int):
        pass

    for bad in (0.0, 1.5, Zero(0), Zero(7), 0j, True):
        obj = {"first": bad, "field20": 0, "field10": 100}
        seen = []
        try:
            callback(obj, 5, lambda o: seen.append("170"),
                     lambda o: seen.append("delegate"))
        except ValueError:
            pass
        else:
            raise AssertionError("numeric first accepted: %r" % (bad,))
        assert obj["field10"] == 100 and seen == []
        holder = make_holder(flag10=1, flag11=0,
                             inner={"first": bad, "field20": 0,
                                    "field10": 100})
        calls = []
        try:
            variant_init(holder, lazy_init_stub(calls),
                         lambda inner, arg: calls.append(arg))
        except ValueError:
            pass
        else:
            raise AssertionError("numeric first accepted: %r" % (bad,))
        assert calls == [] and holder["flag11"] == 0
    # Exact-int wide-zero and object tokens keep their arms.
    obj = {"first": 1 << 64, "field20": 0, "field10": 100}
    seen = []
    callback(obj, 5, lambda o: seen.append("170"),
             lambda o: seen.append("delegate"))
    assert obj["field10"] == 100 and seen == ["delegate"]
    obj = {"first": object(), "field20": 0, "field10": 100}
    seen = []
    callback(obj, 5, lambda o: seen.append("170"),
             lambda o: seen.append("delegate"))
    assert obj["field10"] == 95 and seen == ["delegate"]


def test_respelled_field_keys_refuse_and_unread_arms_stay_unread():
    class Resp(str):
        pass
    calls = []
    def respell(record, name):
        record[Resp(name)] = record.pop(name)
        return record
    holders = []
    for name in ("flag10", "inner", "flag11", "cb_arg"):
        holders.append(respell(make_holder(flag10=1), name))
    # field20 is loaded only when first is null.
    for name, first in (("first", "obj"), ("field20", None)):
        holder = make_holder(flag10=1, inner={
            "first": first, "field20": 0, "field10": 100})
        respell(holder["inner"], name)
        holders.append(holder)
    for holder in holders:
        try:
            variant_init(holder, lazy_init_stub(calls),
                         callback_recorder(calls))
        except KeyError:
            pass
        else:
            raise AssertionError("respelled field key accepted")
    assert calls == []
    obj = respell({"first": "x", "field20": 0, "field10": 100}, "field10")
    try:
        callback(obj, 5, lambda o: None, lambda o: calls.append("d"))
    except KeyError:
        pass
    else:
        raise AssertionError("respelled field10 accepted")
    assert calls == []
    # Unread arms: null inner never reads flag11; set flag11 never
    # reads cb_arg.
    holder = respell(make_holder(flag10=1, inner=0), "flag11")
    variant_init(holder, lazy_init_stub(calls), callback_recorder(calls))
    holder = respell(make_holder(flag10=1, flag11=1), "cb_arg")
    variant_init(holder, lazy_init_stub(calls), callback_recorder(calls))
    assert calls == []


def test_callee_respelling_flag11_refuses_store():
    class Resp(str):
        pass
    holder = make_holder(flag10=1)
    def cb(inner, amount):
        holder[Resp("flag11")] = holder.pop("flag11")
    try:
        variant_init(holder, lazy_init_stub([]), cb)
    except ValueError:
        pass
    else:
        raise AssertionError("respelled flag11 store accepted")
    assert [type(k) for k in holder if k == "flag11"] == [Resp]


def test_pointer_slots_refuse_decimal_fraction_spellings():
    # Decimal/Fraction spellings compare/hash as the qword they
    # equal but are not pointer tokens: Decimal(0) as [inner]
    # read as live, so the callback subtracted from field10 and
    # the variant invoked the callback on a null slot, exactly
    # the arm 0.0 is already refused on.
    for bad in (Decimal(0), Decimal(1), Fraction(0, 1),
                Fraction(1, 1)):
        obj = {"first": bad, "field20": 0, "field10": 100}
        seen = []
        try:
            callback(obj, 5, lambda o: seen.append("170"),
                     lambda o: seen.append("delegate"))
        except ValueError:
            pass
        else:
            raise AssertionError("Decimal/Fraction first accepted: %r"
                                 % (bad,))
        assert obj["field10"] == 100 and seen == []
        holder = make_holder(flag10=1, flag11=0,
                             inner={"first": bad, "field20": 0,
                                    "field10": 100})
        calls = []
        try:
            variant_init(holder, lazy_init_stub(calls),
                         lambda inner, arg: calls.append(arg))
        except ValueError:
            pass
        else:
            raise AssertionError("Decimal/Fraction first accepted: %r"
                                 % (bad,))
        assert calls == [] and holder["flag11"] == 0


def test_refused_values_are_not_rendered_in_refusal_messages():
    # Refusals must not render the refused caller-supplied value:
    # formatting it invokes its __repr__, so an exploding __repr__
    # would replace the ValueError with its own exception.
    repr_calls = []

    class Boom:
        def __repr__(self):
            repr_calls.append(1)
            raise RuntimeError("repr exploded")

    class BoomFloat(float):
        def __repr__(self):
            repr_calls.append(1)
            raise RuntimeError("repr exploded")

    # _flag_byte: exploding-repr flag10.
    try:
        variant_init(make_holder(flag10=Boom()), lazy_init_stub([]),
                     callback_recorder([]))
    except ValueError:
        pass
    else:
        raise AssertionError("exploding-repr flag10 accepted")
    # _qword: exploding-repr field20.
    seen = []
    try:
        callback({"first": "x", "field20": Boom(), "field10": 100}, 5,
                 lambda o: seen.append("170"),
                 lambda o: seen.append("delegate"))
    except ValueError:
        pass
    else:
        raise AssertionError("exploding-repr field20 accepted")
    assert seen == []
    # _is_null_ptr: exploding-repr float-spelling pointer slot.
    obj = {"first": BoomFloat(0.0), "field20": 0, "field10": 100}
    try:
        callback(obj, 5, lambda o: seen.append("170"),
                 lambda o: seen.append("delegate"))
    except ValueError:
        pass
    else:
        raise AssertionError("exploding-repr pointer spelling accepted")
    assert obj["field10"] == 100 and seen == []
    assert repr_calls == []


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]


def main():
    for fn in TESTS:
        fn()
    print("ALL TESTS PASSED (%d tests)" % len(TESTS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
