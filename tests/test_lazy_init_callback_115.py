"""Tests for tools/lazy_init_callback_115.py (node #115 lazy-init
0x605e860 with its callback 0x606a110).

Run with pytest, or directly: ``python3 tests/test_lazy_init_callback_115.py``
prints ALL TESTS PASSED when every check passes.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from lazy_init_callback_115 import callback, lazy_init

PACKET_DIR = Path(__file__).resolve().parents[1] / "research" / \
    "work-items" / "RE-001-lazy-init-callback-115"


def make_holder(flag10=0, inner=None, cb_arg=30):
    if inner is None:
        inner = {"first": "obj", "field20": 0, "field18": 100}
    return {"inner": inner, "cb_arg": cb_arg, "flag10": flag10}


def test_null_inner_skips_flag_and_argument_reads():
    for null in (None, 0, 1 << 64, -(1 << 64)):
        holder = {"inner": null}
        lazy_init(holder)
        assert holder == {"inner": null}


def test_live_inner_still_reads_flag_before_callback():
    # A non-null holder with an unset flag must reach the flag access.
    try:
        lazy_init({"inner": {"first": None}})
    except ValueError as exc:
        assert "flag10" in str(exc)
    else:
        raise AssertionError("live inner skipped the flag read")


def test_inner_none_returns_flag_untouched():
    holder = make_holder(flag10=0)
    holder["inner"] = None
    lazy_init(holder)
    assert holder["flag10"] == 0, holder


def test_inner_null_qword_spelling():
    # [holder] is a qword pointer: a plain 0 (or 2**64 wrapping
    # to it) is the null inner that returns at once, not only
    # None -- the same arm test_null_inner_skips_flag_and_
    # argument_reads pins for None, flag byte unread.
    for null_inner in (0, 2**64):
        holder = {"inner": null_inner}
        lazy_init(holder)
        assert holder == {"inner": null_inner}
        holder = make_holder(flag10=0)
        holder["inner"] = null_inner
        lazy_init(holder)
        assert holder["flag10"] == 0, holder


def test_flag_nonzero_returns_flag_untouched():
    inner = {"first": "obj", "field20": 0, "field18": 100}
    holder = make_holder(flag10=7, inner=inner)
    lazy_init(holder)
    assert holder["flag10"] == 7
    assert inner["field18"] == 100


def test_first_nonzero_subtracts_and_sets_flag():
    inner = {"first": "obj", "field20": 0, "field18": 100}
    holder = make_holder(flag10=0, inner=inner, cb_arg=30)
    lazy_init(holder)
    assert inner["field18"] == 70
    assert holder["flag10"] == 1


def test_both_zero_skips_callback_but_sets_flag():
    inner = {"first": None, "field20": 0, "field18": 50}
    holder = make_holder(flag10=0, inner=inner)
    lazy_init(holder)
    assert inner["field18"] == 50
    assert holder["flag10"] == 1


def test_field20_arm_runs_callback_without_store():
    # The callback's own null arm: [inner] == 0 but [inner + 0x20]
    # != 0, so lazy-init calls it and it returns without storing.
    inner = {"first": None, "field20": 7, "field18": 50}
    holder = make_holder(flag10=0, inner=inner)
    lazy_init(holder)
    assert inner["field18"] == 50
    assert holder["flag10"] == 1


def test_callback_direct_subtract_and_wrap():
    inner = {"first": "obj", "field20": 0, "field18": 5}
    callback(inner, 9)
    assert inner["field18"] == (5 - 9) & ((1 << 64) - 1)


def test_callback_direct_null_first_no_store():
    inner = {"first": None, "field20": 7, "field18": 50}
    callback(inner, 9)
    assert inner["field18"] == 50


def test_second_call_is_noop():
    inner = {"first": "obj", "field20": 0, "field18": 100}
    holder = make_holder(flag10=0, inner=inner, cb_arg=30)
    lazy_init(holder)
    lazy_init(holder)
    assert inner["field18"] == 70
    assert holder["flag10"] == 1


def test_flag_native_byte_width():
    # flag10 is a byte: 256 reads as 0 (callback runs, flag set),
    # -1 reads as 0xff (returns untouched). field20 is a qword.
    inner = {"first": "obj", "field20": 0, "field18": 100}
    holder = make_holder(flag10=256, inner=inner, cb_arg=30)
    lazy_init(holder)
    assert inner["field18"] == 70 and holder["flag10"] == 1
    inner = {"first": "obj", "field20": 0, "field18": 100}
    holder = make_holder(flag10=-1, inner=inner)
    lazy_init(holder)
    assert inner["field18"] == 100 and holder["flag10"] == -1
    inner = {"first": None, "field20": 2**64, "field18": 50}
    holder = make_holder(flag10=0, inner=inner)
    lazy_init(holder)
    assert inner["field18"] == 50 and holder["flag10"] == 1
    try:
        lazy_init(make_holder(flag10=True))
    except ValueError:
        pass
    else:
        raise AssertionError("bool flag not rejected")


def test_unread_fields_and_exact_ints():
    # Malformed qword fields on arms that never read them stay unread:
    # flag set (field20/cb_arg/field18), [inner] non-null (field20),
    # both-zero skip (cb_arg/field18), callback null arm (amount).
    inner = {"first": "obj", "field20": "bad", "field18": "bad"}
    holder = make_holder(flag10=7, inner=inner, cb_arg="bad")
    lazy_init(holder)
    assert holder["flag10"] == 7 and inner["field18"] == "bad"
    inner = {"first": "obj", "field20": "bad", "field18": 100}
    holder = make_holder(flag10=0, inner=inner, cb_arg=30)
    lazy_init(holder)
    assert inner["field18"] == 70 and holder["flag10"] == 1
    inner = {"first": None, "field20": 0, "field18": "bad"}
    holder = make_holder(flag10=0, inner=inner, cb_arg="bad")
    lazy_init(holder)
    assert inner["field18"] == "bad" and holder["flag10"] == 1
    inner = {"first": None, "field20": 7, "field18": "bad"}
    callback(inner, "bad")
    assert inner["field18"] == "bad"
    # Same arm through lazy_init: [inner] == 0 with field20 != 0
    # calls the callback, whose null arm never reads the amount,
    # so a malformed cb_arg stays unread and the flag is set.
    for bad in (True, 1.5, "7", None):
        inner = {"first": None, "field20": 7, "field18": 50}
        holder = make_holder(flag10=0, inner=inner, cb_arg=bad)
        lazy_init(holder)
        assert inner["field18"] == 50 and holder["flag10"] == 1
    # Read fields refuse bool/float/string instead of aliasing/crashing.
    for bad in (True, 1.5, "7", None):
        inner = {"first": None, "field20": bad, "field18": 50}
        try:
            lazy_init(make_holder(flag10=0, inner=inner))
        except ValueError:
            pass
        else:
            raise AssertionError("malformed field20 not rejected: %r" % (bad,))
        inner = {"first": "obj", "field20": 0, "field18": 100}
        try:
            lazy_init(make_holder(flag10=0, inner=inner, cb_arg=bad))
        except ValueError:
            pass
        else:
            raise AssertionError("malformed cb_arg not rejected: %r" % (bad,))
        inner = {"first": "obj", "field20": 0, "field18": bad}
        try:
            callback(inner, 9)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed field18 not rejected: %r" % (bad,))
    # A wide cb_arg is passed at qword width, like the holder load.
    inner = {"first": "obj", "field20": 0, "field18": 100}
    holder = make_holder(flag10=0, inner=inner, cb_arg=(1 << 64) + 30)
    lazy_init(holder)
    assert inner["field18"] == 70 and holder["flag10"] == 1


def test_first_null_qword_spelling():
    # [inner] is a qword: a plain 0 (or 2**64 wrapping to it) is
    # the null the binary tests, not only None.
    for null_first in (0, 2**64):
        inner = {"first": null_first, "field20": 0, "field18": 50}
        holder = make_holder(flag10=0, inner=inner, cb_arg=30)
        lazy_init(holder)
        assert inner["field18"] == 50 and holder["flag10"] == 1
        # The field20 arm still runs the callback, whose null arm
        # returns without storing or reading the amount.
        inner = {"first": null_first, "field20": 7, "field18": 50}
        holder = make_holder(flag10=0, inner=inner, cb_arg="bad")
        lazy_init(holder)
        assert inner["field18"] == 50 and holder["flag10"] == 1
        callback(inner, 9)
        assert inner["field18"] == 50


def test_packet_checks():
    records = json.loads((PACKET_DIR / "records.json").read_text())
    assert records["task_id"] == "RE-001"
    assert records["artifact_sha256"] == \
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    assert [w["name"] for w in records["windows"]] == \
        ["lazy_init", "callback"]
    assert len(records["caller_records"]) == 2
    for name in ("function_0x605e860.txt", "function_0x606a110.txt",
                 "frames.txt", "relocations.txt", "verify.py",
                 "census.py", "export_excerpts.py", "MANIFEST.sha256",
                 "README.md"):
        assert (PACKET_DIR / name).exists(), name


def test_refusals_do_not_format_the_rejected_value():
    # The refusal messages formatted the rejected value with
    # %r: a raising __repr__ replaced the ValueError with its
    # own exception, and a lone-surrogate spelling made the
    # refusal text unencodable as UTF-8.
    class Evil:
        def __repr__(self):
            raise RuntimeError("repr ran on the refusal path")

    class EvilInt(int):
        def __repr__(self):
            raise RuntimeError("repr ran on the refusal path")

    inner = {"first": "obj", "field20": 0, "field18": Evil()}
    try:
        callback(inner, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("evil field18 accepted")
    inner = {"first": EvilInt(0), "field20": 0, "field18": 100}
    try:
        callback(inner, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("evil first accepted")
    assert inner["field18"] == 100
    inner = {"first": "obj", "field20": 0, "field18": 100}
    try:
        callback(inner, "\ud800")
    except ValueError as exc:
        str(exc).encode("utf-8")
    else:
        raise AssertionError("surrogate amount accepted")
    assert inner["field18"] == 100
    # Exact values are unchanged.
    callback(inner, 7)
    assert inner["field18"] == 93


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]


def main():
    for fn in TESTS:
        fn()
    print("ALL TESTS PASSED (%d tests)" % len(TESTS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


def test_holder_and_inner_must_be_exact_dicts():
    class Lying(dict):
        pass

    live = {"first": "obj", "field20": 0, "field18": 100}
    for bad_holder in (Lying(inner=live, cb_arg=1, flag10=0),
                       ["inner"], "holder", True, {}):
        try:
            lazy_init(bad_holder)
        except ValueError:
            pass
        else:
            raise AssertionError("holder accepted: %r" % (bad_holder,))
    for bad_inner in (Lying(first="obj", field20=0, field18=100),
                      0x1000, "inner", ["first"]):
        try:
            lazy_init({"inner": bad_inner, "cb_arg": 1, "flag10": 0})
        except ValueError:
            pass
        else:
            raise AssertionError("inner accepted: %r" % (bad_inner,))
        try:
            callback(bad_inner, 1)
        except ValueError:
            pass
        else:
            raise AssertionError("callback inner accepted: %r"
                                 % (bad_inner,))
    # Unread arms stay unread: a null inner needs no flag10, and
    # the field20 arm never reads cb_arg.
    holder = {"inner": None}
    lazy_init(holder)
    assert holder == {"inner": None}
    inner = {"first": None, "field20": 7, "field18": 50}
    holder = {"inner": inner, "flag10": 0}
    lazy_init(holder)
    assert inner["field18"] == 50 and holder["flag10"] == 1


def test_pointer_qword_rejects_bool_and_int_subclass():
    class Pointer(int):
        pass

    # False/Pointer(0) spell the null qword [inner] but read as
    # live, so the callback subtracted on a null pointer; True
    # aliased qword 1. Exact ints and opaque tokens still work.
    for bad in (False, True, Pointer(0), Pointer(1)):
        inner = {"first": bad, "field20": 0, "field18": 100}
        try:
            callback(inner, 7)
        except ValueError:
            pass
        else:
            raise AssertionError("first accepted: %r" % (bad,))
        assert inner["field18"] == 100
        holder = {"inner": {"first": bad, "field20": 0, "field18": 100},
                  "cb_arg": 7, "flag10": 0}
        try:
            lazy_init(holder)
        except ValueError:
            pass
        else:
            raise AssertionError("lazy first accepted: %r" % (bad,))
        assert holder["flag10"] == 0
    inner = {"first": "obj", "field20": 0, "field18": 100}
    callback(inner, 7)
    assert inner["field18"] == 93
    inner = {"first": 0, "field20": 0, "field18": 100}
    callback(inner, 7)
    assert inner["field18"] == 100
