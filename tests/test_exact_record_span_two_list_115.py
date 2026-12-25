"""Exact-record/constants tests for node #115 two-list aggregate
0x5f13130 and span-count predicate 0x5f6ea90 models.

Run: python3 tests/test_exact_record_span_two_list_115.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "tools"))

import span_count_predicate_115 as span
import two_list_aggregate_115 as agg

MASK = (1 << 64) - 1


def raises(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("expected ValueError from %r" % (fn,))


class EvilRepr:
    def __repr__(self):
        raise RuntimeError("repr must not run")


class StrSub(str):
    pass


def main():
    # Controls: documented shapes still work.
    assert agg.element_terms(agg.Payload(5, 6, 7)) == 18
    assert agg.aggregate([agg.Payload(1, 2, 3)], [agg.Payload(10, 0, 0)],
                         agg.Payload(1, 1, 1)) == 6 + 10 - 3
    assert agg.aggregate([], []) == 0
    assert agg.threshold_check(10, 0, 0, 0, 4, 6) is True
    assert agg.threshold_check(0, 0, 0, 0, 0, 0) is False
    assert agg.refresh(7, True) == {"cached_total": 7,
                                     "list2_nonempty": True}
    # Span 384 -> shifted 3 -> 3 * magic mod 2**64 == 1.
    assert span.span_count_predicate({0: 1, 8: 0, 16: 384}) == 1
    assert span.span_count_predicate({0: 2, 8: 0, 16: 384}) == 0
    assert span.loop_steps(0, 0x300) == 2
    assert span.site_disposition(0, 0, 0, 0) == "cleanup"
    assert span.site_disposition(1, 0, 0, 0) == "followup"
    assert span.site_disposition(1, 0, 0x180, 9) == "loop:1:followup"

    # Payload record must be the exact stored record.
    p = agg.Payload(1, 2, 3)
    p.__dict__ = [1, 2, 3]
    raises(agg.element_terms, p)
    p = agg.Payload(1, 2, 3)
    p.__dict__ = "slot_a50 slot_a58 direct"
    raises(agg.element_terms, p)
    p = agg.Payload(1, 2, 3)
    p.__dict__ = {StrSub("slot_a50"): 9, "slot_a58": 2, "direct": 3}
    raises(agg.element_terms, p)
    p = agg.Payload(1, 2, 3)
    p.extra = 9
    raises(agg.element_terms, p)
    p = agg.Payload(1, 2, 3)
    del p.direct
    raises(agg.element_terms, p)

    # Span object: static refusal and exact key set.
    raises(span.span_count_predicate, EvilRepr())
    raises(span.span_count_predicate, {0: 1, 8: 0, 16: 384, 24: 0})
    raises(span.span_count_predicate, {0: 1, 8: 0, 16.0: 384})
    raises(span.span_count_predicate, {0: 1, 8: 0})
    raises(span.span_count_predicate, {0: 1, 8: 0, 16: 384, True: 0})

    # Pinned constants, read only on arms that use them.
    saved = agg.MASK
    try:
        agg.MASK = 0xFF
        raises(agg.element_terms, agg.Payload(1, 2, 3))
        raises(agg.threshold_check, 10, 0, 0, 0, 4, 6)
        raises(agg.threshold_check, 0, 5, 3, 3, 0, 0)
        assert agg.aggregate([], []) == 0
        assert agg.threshold_check(0, 0, 0, 0, 0, 0) is False
        assert agg.refresh(7, False)["cached_total"] == 7
        del agg.MASK
        raises(agg.element_terms, agg.Payload(1, 2, 3))
    finally:
        agg.MASK = saved
    saved = (span.MASK64, span.MAGIC, span.STEP)
    try:
        span.MAGIC = 1
        raises(span.span_count_predicate, {0: 1, 8: 0, 16: 384})
        assert span.site_disposition(0, 0, 0, 0) == "cleanup"
        span.MAGIC = saved[1]
        span.STEP = 0x100
        raises(span.loop_steps, 0, 0x300)
        raises(span.site_disposition, 1, 0, 0x180, 0)
        span.STEP = saved[2]
        del span.MASK64
        raises(span.span_count_predicate, {0: 1, 8: 0, 16: 384})
        raises(span.site_disposition, 1, 0, 0, 0)
        assert span.site_disposition(0, 0, 0, 0) == "cleanup"
    finally:
        span.MASK64, span.MAGIC, span.STEP = saved

    # Restored controls.
    assert agg.element_terms(agg.Payload(MASK, 2, 0)) == 1
    assert span.span_count_predicate({0: 1, 8: 0, 16: 384}) == 1
    print("ok")


if __name__ == "__main__":
    main()
