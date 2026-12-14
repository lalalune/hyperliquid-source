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
    holder = {"inner": None}
    lazy_init(holder)
    assert holder == {"inner": None}


def test_inner_none_returns_flag_untouched():
    holder = make_holder(flag10=0)
    holder["inner"] = None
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


def test_non_plain_records_refused_not_read_by_duck_typing():
    # A dict subclass answering the fields but swallowing stores
    # used to run the callback while the flag store vanished, so a
    # second lazy-init subtracted again instead of returning on the
    # set flag.  List/str/None records crashed with TypeError.
    class LyingHolder(dict):
        def __getitem__(self, key):
            return self._fields[key]

        def __setitem__(self, key, value):
            pass

    inner = {"first": "obj", "field20": 0, "field18": 100}
    holder = LyingHolder()
    holder._fields = {"inner": inner, "cb_arg": 30, "flag10": 0}
    for bad_holder in (holder, ["inner"], "holder", None):
        try:
            lazy_init(bad_holder)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "non-plain holder not refused: %r" % (bad_holder,))
    assert inner["field18"] == 100

    class LyingInner(dict):
        def __getitem__(self, key):
            return {"first": "obj", "field20": 0,
                    "field18": 100}[key]

        def __setitem__(self, key, value):
            pass

    for bad_inner in (LyingInner(), ["first"], "inner", 7):
        try:
            lazy_init(make_holder(flag10=0, inner=bad_inner))
        except ValueError:
            pass
        else:
            raise AssertionError(
                "non-plain inner not refused: %r" % (bad_inner,))
        try:
            callback(bad_inner, 9)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "callback accepted non-plain inner: %r" % (bad_inner,))
    # The inner record stays unread on the flag-set return, exactly
    # like its fields: a malformed inner cannot crash that arm.
    holder = make_holder(flag10=7, inner=["not", "a", "record"])
    lazy_init(holder)
    assert holder["flag10"] == 7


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


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]


def main():
    for fn in TESTS:
        fn()
    print("ALL TESTS PASSED (%d tests)" % len(TESTS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
