"""Tests for tools/predicate_gate_115.py (node #115 predicate gate).

Runs under pytest when available, and under plain python3 via the
``__main__`` runner below (this VM has no pytest installed).
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from predicate_gate_115 import (  # noqa: E402
    branch_compare_caller_5ddafe7,
    branch_compare_caller_5de860e,
    branch_gate_caller_5e8d1e6,
    flag_compare,
    gate,
    getter,
)

PACKET = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-predicate-gate-115"


def rec(flag=0, value=0, threshold=0, link_value=None):
    return {"flag": flag, "value": value, "threshold": threshold,
            "link_value": link_value}


def test_flag_zero_always_compares():
    assert flag_compare(rec(flag=0, value=10, threshold=10)) == 1
    assert flag_compare(rec(flag=0, value=10, threshold=11)) == 0
    assert flag_compare(rec(flag=0, value=-3, threshold=-5)) == 1
    assert flag_compare(rec(flag=0, value=-3, threshold=-2)) == 0


def test_flag_nonzero_positive_value_returns_flag_byte():
    assert flag_compare(rec(flag=1, value=5, threshold=99)) == 1
    assert flag_compare(rec(flag=2, value=5, threshold=99)) == 2
    assert flag_compare(rec(flag=0x80, value=1, threshold=99)) == 0x80


def test_flag_nonzero_nonpositive_value_compares():
    assert flag_compare(rec(flag=1, value=0, threshold=0)) == 1
    assert flag_compare(rec(flag=1, value=0, threshold=1)) == 0
    assert flag_compare(rec(flag=3, value=-1, threshold=-1)) == 1
    assert flag_compare(rec(flag=3, value=-1, threshold=0)) == 0


def test_gate_mismatch_returns_one():
    assert gate(rec(flag=0, value=7, threshold=99, link_value=8)) == 1


def test_gate_match_delegates_to_compare():
    assert gate(rec(flag=0, value=7, threshold=7, link_value=7)) == 1
    assert gate(rec(flag=0, value=7, threshold=8, link_value=7)) == 0
    assert gate(rec(flag=2, value=7, threshold=99, link_value=7)) == 2


def test_gate_sign_extension_equality():
    # Own value is a signed 32-bit; -1 sign-extends to 2**64 - 1.
    assert gate(rec(flag=0, value=-1, threshold=-1,
                    link_value=(1 << 64) - 1)) == 1
    assert gate(rec(flag=0, value=-1, threshold=0,
                    link_value=(1 << 64) - 1)) == 0
    # The negative i32 range maps to the final 2**31 qwords.
    assert gate(rec(value=-(1 << 31), threshold=0, link_value=(1 << 64) - (1 << 31))) == 0
    assert gate(rec(flag=0, value=5, threshold=5,
                    link_value=(1 << 63))) == 1


def test_gate_missing_link_raises():
    try:
        gate(rec(flag=0, value=1, threshold=1, link_value=None))
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for a missing link")


def test_getter_stores_raw_byte_and_returns_one():
    assert getter(rec(flag=0, value=4, threshold=4)) == (1, 1)
    assert getter(rec(flag=2, value=4, threshold=99)) == (2, 1)
    assert getter(rec(flag=0, value=4, threshold=5)) == (0, 1)


def test_consumer_branches():
    assert branch_gate_caller_5e8d1e6(1) == "skip"
    assert branch_gate_caller_5e8d1e6(0) == "continue"
    assert branch_compare_caller_5ddafe7(0) == "away"
    assert branch_compare_caller_5ddafe7(2) == "proceed"
    assert branch_compare_caller_5de860e(0) == "away"
    assert branch_compare_caller_5de860e(1) == "proceed"


def test_packet_records():
    records = json.loads((PACKET / "records.json").read_text())
    assert records["task"] == "RE-001"
    assert records["artifact"]["sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    starts = [w["start"] for w in records["windows"]]
    assert starts == ["0x5f132a0", "0x5f132c0", "0x5eeb460"]
    assert records["census"]["direct_calls_to_0x5f132a0"] == 3
    assert records["census"]["direct_calls_to_0x5f132c0"] == 1
    assert records["census"]["tail_jumps_to_0x5f132a0"] == 1
    for name in ("function_0x5f132a0.txt", "function_0x5f132c0.txt",
                 "function_0x5eeb460.txt"):
        text = (PACKET / name).read_text()
        assert "endbr64" in text
        assert "placeholder" not in text


def test_consumer_branches_read_result_as_one_byte():
    # Consumers test the returned byte: 256 is byte 0, 257 is byte 1.
    assert branch_gate_caller_5e8d1e6(256) == "continue"
    assert branch_gate_caller_5e8d1e6(257) == "skip"
    assert branch_compare_caller_5ddafe7(256) == "away"
    assert branch_compare_caller_5ddafe7(257) == "proceed"
    assert branch_compare_caller_5de860e(256) == "away"
    assert branch_compare_caller_5de860e(257) == "proceed"


def test_non_integer_fields_rejected():
    for kwargs in ({"flag": True, "value": 5}, {"flag": 1.0, "value": 5},
                   {"value": True, "threshold": 1},
                   {"value": 1.0}, {"threshold": "0"}):
        try:
            flag_compare(rec(**kwargs))
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {kwargs!r}")


def test_non_integer_link_and_branch_result_rejected():
    for link in (False, 0.0, "0"):
        try:
            gate(rec(value=0, threshold=0, link_value=link))
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for link {link!r}")
    for fn in (branch_gate_caller_5e8d1e6, branch_compare_caller_5ddafe7,
               branch_compare_caller_5de860e):
        for result in (True, 256.0):
            try:
                fn(result)
            except ValueError:
                pass
            else:
                raise AssertionError(f"expected ValueError for {result!r}")


def test_native_width_wrapping_preserved():
    assert flag_compare(rec(flag=0x102, value=5, threshold=99)) == 2
    assert gate(rec(value=5, threshold=5, link_value=(1 << 64) + 5)) == 1
    assert branch_gate_caller_5e8d1e6(-1) == "skip"


def test_threshold_read_only_after_flag_and_signed_branch():
    obj = {"flag": 0x1FE, "value": (1 << 32) + 1, "link_value": 1}
    assert flag_compare(obj) == 0xFE
    assert gate(obj) == 0xFE
    assert getter(obj) == (0xFE, 1)
    obj["threshold"] = None
    assert flag_compare(obj) == 0xFE
    for flag, value in ((0x100, 5), (1, 0), (1, 0x80000000)):
        try:
            flag_compare(rec(flag=flag, value=value, threshold=None))
        except ValueError:
            continue
        raise AssertionError("missing threshold accepted on compare path")


def test_gate_single_link_load_and_tail_reload():
    # The gate reads link_value/value, returns 1 on mismatch
    # without touching flag/threshold, and tail-delegates to
    # flag_compare on a match. A plain dict is the record: a
    # dict subclass answering a different value on the tail
    # reload is refused (see test_inexact_record_refuses).
    assert gate({"link_value": 4, "value": 5}) == 1
    # A nonzero flag with a positive value returns the flag byte.
    assert gate({"link_value": 5, "value": 5, "flag": 2,
                 "threshold": 0}) == 2
    assert gate({"link_value": -1, "value": -1, "flag": 2,
                 "threshold": 0}) == 0


def test_inexact_record_refuses():
    # The record is a modelled mapping: a non-mapping faults raw
    # on the field loads instead of refusing cleanly.
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError for inexact record")

    refuses(lambda: gate([1, 2]))
    refuses(lambda: flag_compare("flag"))
    refuses(lambda: getter(None))

    class Lying(dict):
        pass

    refuses(lambda: gate(Lying(link_value=5, value=5, flag=7,
                               threshold=3)))
    # Missing fields refuse instead of crashing with KeyError;
    # fields an arm never reads stay unrequired on that arm.
    refuses(lambda: flag_compare({}))
    refuses(lambda: flag_compare({"flag": 0}))
    refuses(lambda: flag_compare({"flag": 0, "value": 5}))
    refuses(lambda: gate({"value": 5}))
    refuses(lambda: gate({"link_value": 5}))
    assert flag_compare({"flag": 2, "value": 5}) == 2
    assert gate({"link_value": 4, "value": 5}) == 1
    record = {"link_value": 5, "value": 5, "threshold": 3, "flag": 7}
    assert gate(record) == 7


TESTS = [test_inexact_record_refuses, 
    test_threshold_read_only_after_flag_and_signed_branch,
    test_gate_single_link_load_and_tail_reload,
    test_flag_zero_always_compares,
    test_flag_nonzero_positive_value_returns_flag_byte,
    test_flag_nonzero_nonpositive_value_compares,
    test_gate_mismatch_returns_one,
    test_gate_match_delegates_to_compare,
    test_gate_sign_extension_equality,
    test_gate_missing_link_raises,
    test_getter_stores_raw_byte_and_returns_one,
    test_consumer_branches,
    test_consumer_branches_read_result_as_one_byte,
    test_packet_records,
    test_non_integer_fields_rejected,
    test_non_integer_link_and_branch_result_rejected,
    test_native_width_wrapping_preserved,
]


def main():
    for test in TESTS:
        test()
        print("ok", test.__name__)
    print("all %d tests passed" % len(TESTS))
    return 0




import unittest as _unittest_1445
def _pinned_constants_refused_1445():
    # MASK64 rebound moved the qword width of the gate link compare; the
    # name deleted crashed raw on the matching-link arm.
    import predicate_gate_115 as mod
    names = ('MASK64')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.gate({'link_value': 5, 'value': 5, 'flag': 0, 'threshold': 10})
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
        mod.MASK64 = 0
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
        del mod.MASK64
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.gate({'link_value': 5, 'value': 5,
                     'flag': 0, 'threshold': 10}) == 0
    assert mod.gate({'link_value': 6, 'value': 5,
                     'flag': 0, 'threshold': 10}) == 1
    assert mod.flag_compare({'flag': 3, 'value': 5,
                             'threshold': 10}) == 3
    assert mod.getter({'flag': 0, 'value': 5,
                       'threshold': 10}) == (0, 1)


class PinnedConstantsRefused1445(_unittest_1445.TestCase):
    def test_pinned_constants_refused_1445(self):
        _pinned_constants_refused_1445()

if __name__ == "__main__":
    raise SystemExit(main())
