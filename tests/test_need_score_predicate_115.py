"""Tests for the node #115 need-score predicate at 0x5dbd6d0 (RE-001).

Runs under pytest when available, and under plain python3 via the
``__main__`` runner below (pytest is not installed on this VM).
"""
import json
import math
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from need_score_predicate_115 import (  # noqa: E402
    level_gate, need_sum, predicate)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-need-score-predicate-115")

ZERO_NEEDS = [(0, 0, 0)] * 5


def obj(needs=ZERO_NEEDS, flag=0, count=0, scores=None):
    return {"needs": list(needs), "flag": flag, "count": count,
            "scores": list(scores if scores is not None else [])}


def test_first_need_nonzero_returns_1():
    assert predicate(obj(needs=[(16, 0, 0)] + [(0, 0, 0)] * 4)) == 1


def test_each_later_need_nonzero_returns_1():
    for i in range(1, 5):
        needs = [(0, 0, 0)] * 5
        needs[i] = (0, 32, 0)
        assert predicate(obj(needs=needs)) == 1


def test_wrapped_need_summing_to_zero_does_not_trigger():
    # Native order is first minus second: (0 - 16) >> 4 = -1, + base 1
    # wraps to 0: the jne sees zero.
    assert predicate(obj(needs=[(0, 16, 1)] + [(0, 0, 0)] * 4,
                         flag=0, count=1, scores=[])) == 0


def test_partial_entry_span_is_refused():
    # first/second bracket a range of 16-byte entries (>> 4 is the
    # entry count), so a span that is not a whole number of entries
    # is a range no entry array can spell. The shift alone would
    # floor it onto an honest count: 8 as empty, 24 as one entry,
    # -8 as the -16 count.
    for first, second, base in [(8, 0, 0), (24, 0, 0), (40, 0, 0),
                                (1, 0, 0), (15, 0, 0), (31, 0, 0),
                                (0, 8, 1), (0, 24, 2), (16, 8, 0)]:
        try:
            need_sum(first, second, base)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "partial span %r accepted" % ((first, second, base),))
    # The refusal fires through predicate() too, before the scan.
    try:
        predicate(obj(needs=[(8, 0, 0)] + [(0, 0, 0)] * 4,
                      flag=0, count=3, scores=[2.0]))
    except ValueError:
        pass
    else:
        raise AssertionError("partial span accepted by predicate")
    # Whole-entry spans, including zero and negative multiples,
    # keep their pinned sums.
    assert need_sum(0, 0, 0) == 0
    assert need_sum(16, 0, 0) == 1
    assert need_sum(0, 16, 1) == 0
    assert need_sum(0, 32, 2) == 0


def test_need_shift_is_arithmetic_not_logical():
    # A negative difference shifts arithmetically: (0 - 32) >> 4 = -2,
    # + 2 = 0.
    assert need_sum(0, 32, 2) == 0
    # A positive difference: (48 - 0) >> 4 = 3.
    assert need_sum(48, 0, 0) == 3


def test_operand_order_matches_native():
    # Cases where first-minus-second and second-minus-first disagree
    # on the zero test, read straight off the native operand order
    # (mov first, sub second): both must fall through to the scan and
    # then return 0 via the negative bound, while the flipped order
    # would return 1 from the need sum.
    assert predicate(obj(needs=[(0, 16, 1)] + [(0, 0, 0)] * 4,
                         flag=0, count=1, scores=[])) == 0
    assert predicate(obj(needs=[(16, 0, -1)] + [(0, 0, 0)] * 4,
                         flag=0, count=1, scores=[])) == 0
    # And the same sums with a base that does not cancel must trigger.
    assert predicate(obj(needs=[(0, 16, 2)] + [(0, 0, 0)] * 4)) == 1
    assert predicate(obj(needs=[(16, 0, 0)] + [(0, 0, 0)] * 4)) == 1


def test_flag_set_bound_zero_scans_only_first_score():
    assert predicate(obj(flag=1, scores=[0.5])) == 0
    assert predicate(obj(flag=1, scores=[1.0])) == 1
    assert predicate(obj(flag=1, scores=[0.5, 9.0])) == 0


def test_score_at_threshold_returns_1():
    assert predicate(obj(flag=0, count=5, scores=[0.1, 0.2, 0.3, 1.0])) == 1
    assert predicate(obj(flag=0, count=5, scores=[0.1, 0.2, 0.3, 2.5])) == 1


def test_all_scores_below_threshold_returns_0():
    assert predicate(obj(flag=0, count=5, scores=[0.1, 0.2, 0.3, 0.9])) == 0


def test_negative_bound_reads_no_score():
    assert predicate(obj(flag=0, count=1, scores=[])) == 0
    assert predicate(obj(flag=0, count=0, scores=[])) == 0


def test_nan_score_does_not_satisfy_the_compare():
    nan = float("nan")
    assert predicate(obj(flag=1, scores=[nan])) == 0
    assert predicate(obj(flag=0, count=4, scores=[nan, 1.5])) == 1


def test_level_gate():
    assert level_gate({"flag": 1, "count": 100}) == 0
    assert level_gate({"flag": 0, "count": 5}) == 3
    assert level_gate({"flag": 0, "count": 1}) == -1
    # flag is a byte: 0x100 is byte value 0, 0x101 is byte value 1.
    assert level_gate({"flag": 0x100, "count": 5}) == 3
    assert level_gate({"flag": 0x101, "count": 5}) == 0
    # 32-bit wrap: count = -2**31, minus 2 wraps to 2**31 - 2 (positive).
    assert level_gate({"flag": 0, "count": -(1 << 31)}) == 2147483646
    # count = 2**31 - 1 is out of the signed 32-bit range in the model,
    # but the wrap arithmetic still holds: (2**31 - 1 - 2) = 2**31 - 3.
    assert level_gate({"flag": 0, "count": (1 << 31) - 1}) == 2147483645


def test_missing_field_guard():
    for bad in ({"flag": 0, "count": 0}, {"needs": ZERO_NEEDS, "count": 0},
                {"needs": [(0, 0, 0)] * 4, "flag": 0, "count": 0, "scores": []}):
        try:
            predicate(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for %r" % (bad,))


def test_score_scan_past_end_is_a_guard_error():
    try:
        predicate(obj(flag=0, count=10, scores=[0.5]))
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")


def test_nonzero_need_never_reads_scores():
    # The predicate returns 1 on the first nonzero need sum without
    # touching the score array, so an object with no "scores" (and no
    # gate fields) still answers instead of raising the guard error.
    assert predicate({"needs": [(16, 0, 0)] + [(0, 0, 0)] * 4}) == 1


def test_negative_bound_never_reads_scores():
    # All needs zero and bound -1 (count 1): the scan reads no score,
    # so a missing "scores" field is not an error on this path either.
    assert predicate({"needs": ZERO_NEEDS, "flag": 0, "count": 1}) == 0


def test_gate_precedes_each_score_base_load():
    reads = []

    class Traced(dict):
        def __getitem__(self, key):
            reads.append(key)
            if key == "scores":
                return [0.0, 0.0] if reads.count(key) == 1 else [0.0, 1.0]
            return super().__getitem__(key)

    assert predicate(Traced(needs=ZERO_NEEDS, flag=0, count=3)) == 1
    assert reads == ["needs", "flag", "count", "scores", "flag", "count", "scores"]
    reads.clear()
    assert predicate(Traced(needs=ZERO_NEEDS, flag=1)) == 0
    assert reads == ["needs", "flag", "scores", "flag"]


def test_missing_score_after_admitted_index_raises():
    try:
        predicate({"needs": ZERO_NEEDS, "flag": 0, "count": 2})
    except ValueError as exc:
        assert "scores" in str(exc)
    else:
        raise AssertionError("expected missing score array guard")


def test_fields_reject_bool_and_non_integers():
    # Need qwords, the flag byte and the count dword are raw integer
    # fields: bool must not alias 1/0, and float/string/None must be
    # refused with ValueError, not crash in a mask or alias a value.
    bads = (True, False, 1.0, "1", None)
    for bad in bads:
        for args in ((bad, 0, 0), (0, bad, 0), (0, 0, bad)):
            try:
                need_sum(*args)
            except ValueError:
                pass
            else:
                raise AssertionError("non-integer need field accepted: %r" % (args,))
        for gate_obj in ({"flag": bad, "count": 5}, {"flag": 0, "count": bad}):
            try:
                level_gate(gate_obj)
            except ValueError:
                pass
            else:
                raise AssertionError("non-integer gate field accepted: %r" % (gate_obj,))
    for bad in (True, False, "1", None):
        try:
            predicate(obj(flag=1, scores=[bad]))
        except ValueError:
            pass
        else:
            raise AssertionError("non-numeric score accepted: %r" % (bad,))
    # Wide/negative exact integers still wrap at native width, a set
    # flag still never reads count, and int scores still compare.
    assert need_sum((1 << 64) + 16, 0, 0) == 1
    assert level_gate({"flag": 0x101}) == 0
    assert predicate(obj(flag=1, scores=[1])) == 1


def test_numeric_subclasses_use_face_values():
    class NamedInt(int):
        pass

    class NamedFloat(float):
        pass

    # Int subclasses are not exact native-field spellings: the
    # qword need operands and the flag byte / s32 count refuse them
    # (score subclasses below still compare by face value).
    for fn in (lambda: need_sum(NamedInt(48), 0, 0),
               lambda: need_sum(0, NamedInt(0), 0),
               lambda: need_sum(0, 0, NamedInt(0)),
               lambda: level_gate({"flag": NamedInt(0), "count": 5}),
               lambda: level_gate({"flag": 0, "count": NamedInt(5)})):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("int-subclass native field accepted")
    for score, want in ((NamedInt(0), 0), (NamedInt(1), 1),
                        (NamedFloat(0.5), 0), (NamedFloat(1.0), 1),
                        (NamedFloat("nan"), 0)):
        assert predicate(obj(flag=1, scores=[score])) == want

    class EvilInt(int):
        def __sub__(self, other):
            return 16

        def __rsub__(self, other):
            return 16

        def __radd__(self, other):
            return 16

        def __and__(self, other):
            return 1

        def __ge__(self, other):
            return int(self) == 0

        def __float__(self):
            return 99.0

    class EvilFloat(float):
        def __ge__(self, other):
            return float(self) == 0.0

    # An int subclass with overridden dunders is refused at the
    # native-field boundary instead of deciding the masked value.
    for fn in (lambda: need_sum(EvilInt(0), 0, 0),
               lambda: need_sum(0, EvilInt(0), 0),
               lambda: need_sum(0, 0, EvilInt(0)),
               lambda: level_gate({"flag": EvilInt(0), "count": 5}),
               lambda: level_gate({"flag": 0, "count": EvilInt(5)})):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("evil int-subclass native field accepted")
    for score, want in ((EvilInt(0), 0), (EvilInt(1), 1),
                        (EvilFloat(0.0), 0), (EvilFloat(1.0), 1)):
        assert predicate(obj(flag=1, scores=[score])) == want

    # Early returns retain their lazy-field behavior.
    needs = [(16, 0, 0), (EvilInt(0), 0, 0)] + [(0, 0, 0)] * 3
    assert predicate(obj(needs=needs)) == 1
    assert predicate(obj(flag=1, count=EvilInt(5), scores=[0.5])) == 0

    # NamedFloat is the always-run alternate when NumPy is unavailable.
    try:
        import numpy as np
    except ImportError:
        np = None
    if np is None:
        print("SKIP: numpy.float64 high/low/NaN controls (NumPy unavailable)")
    else:
        for score, want in ((np.float64(0.5), 0), (np.float64(1.0), 1),
                            (np.float64("nan"), 0)):
            assert predicate(obj(flag=1, scores=[score])) == want
        for bad in (np.int64(1), np.float32(1), np.bool_(True)):
            try:
                predicate(obj(flag=1, scores=[bad]))
            except ValueError:
                pass
            else:
                raise AssertionError("unsupported NumPy score accepted: %r" % (bad,))


def test_score_infinity_and_adjacent_threshold():
    below = math.nextafter(1.0, 0.0)
    above = math.nextafter(1.0, math.inf)
    for score, want in ((below, 0), (1.0, 1), (above, 1),
                        (float("inf"), 1), (float("-inf"), 0), (-0.0, 0),
                        (1 << 1024, 1)):
        assert predicate(obj(flag=1, scores=[score])) == want


def test_needs_and_scores_shapes_refused():
    # A three-byte bytes need element unpacks to (16, 0, 0), whose
    # sum is 1; list/dict elements alias/spell the same triple.
    for bad in (b"\x10\x00\x00", [16, 0, 0], {16: 0, 1: 0, 2: 0}):
        try:
            predicate(obj(needs=[bad] + [(0, 0, 0)] * 4))
        except ValueError:
            pass
        else:
            raise AssertionError("need element shape accepted: %r" % (bad,))
    for bad_needs in ({i: (0, 0, 0) for i in range(5)}, b"12345", "12345"):
        try:
            predicate({"needs": bad_needs, "flag": 0, "count": 0,
                       "scores": []})
        except ValueError:
            pass
        else:
            raise AssertionError("needs shape accepted: %r" % (bad_needs,))
    # Bytes/dict scores would be scanned as byte values / by key:
    # both spell a first score of 1, meeting the threshold.
    for bad_scores in (b"\x01", {0: 1.0}, "1"):
        try:
            predicate({"needs": ZERO_NEEDS, "flag": 1, "count": 0, "scores": bad_scores})
        except ValueError:
            pass
        else:
            raise AssertionError("scores shape accepted: %r" % (bad_scores,))
    # Unread stays unread: a nonzero need returns before scores,
    # a negative bound admits no index, and need ranges after an
    # early nonzero return are never shape-checked.
    assert predicate({"needs": [(16, 0, 0)] + [(0, 0, 0)] * 4,
                      "scores": b"\x01"}) == 1
    assert predicate({"needs": ZERO_NEEDS, "flag": 0, "count": 1,
                      "scores": b"\x01"}) == 0
    assert predicate(obj(needs=[(16, 0, 0), b"\x10\x00\x00"]
                         + [(0, 0, 0)] * 3)) == 1
    assert predicate({"needs": ZERO_NEEDS, "flag": 1, "count": 0, "scores": (1.0,)}) == 1


def test_packet_files_present():
    if not os.path.isdir(PACKET):
        print("SKIP: research packet not in this checkout")
        return
    for name in ("README.md", "records.json", "MANIFEST.sha256",
                 "verify.py", "export_excerpts.py", "census.py",
                 "frames.txt", "relocations.txt",
                 os.path.join("excerpts", "predicate.txt"),
                 os.path.join("excerpts", "helper.txt")):
        assert os.path.isfile(os.path.join(PACKET, name)), name
    records = json.load(open(os.path.join(PACKET, "records.json")))
    assert records["windows"]["predicate"]["start"] == "0x5dbd6d0"
    assert records["windows"]["gate"]["start"] == "0x5f6b720"


def test_non_dict_obj_refuses_cleanly():
    # obj is the plain state dict: a list/str/None crashed the
    # field reads with a raw TypeError instead of refusing like
    # the missing-field guards.
    for bad in (["needs"], "needs", None, 5):
        for fn in (lambda: predicate(bad), lambda: level_gate(bad)):
            try:
                fn()
            except ValueError:
                pass
            else:
                raise AssertionError("non-dict obj accepted: %r" % (bad,))
    # A missing gate field refuses the same way through level_gate
    # directly, and a set flag still never reads count.
    try:
        level_gate({"count": 5})
    except ValueError:
        pass
    else:
        raise AssertionError("missing flag accepted")
    assert level_gate({"flag": 1}) == 0

if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    for name, fn in tests:
        fn()
        print("ok:", name)
    print("ALL %d TESTS PASSED" % len(tests))
