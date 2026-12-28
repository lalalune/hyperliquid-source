#!/usr/bin/env python3
"""Second-buffer span checks for the 0x5d519d0 destructor chain."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from destructor_chain_519d0_115 import CompositeObject, destroy_chain  # noqa: E402


def _obj(cap_size, first_count=8):
    return CompositeObject(
        first_chunk=["f%d" % i for i in range(8)],
        first_count=first_count,
        second_chunk=["s0", "s1"], second_begin="buf",
        second_end="end", second_cap_size=cap_size)


def _refused(cap_size, first_count=8):
    obj = _obj(cap_size, first_count)
    try:
        destroy_chain(obj)
    except ValueError:
        assert obj.first_count == first_count
        assert obj.second_end == "end"
        return
    raise AssertionError("below-span buffer accepted: %r" % (cap_size,))


def test_buffer_below_second_chunk_range_refused():
    _refused(0)
    _refused(8)
    _refused(15)
    # The span invariant holds even when the literal index rule
    # leaves the second chunk unvisited.
    _refused(8, first_count=0)


def test_exact_and_larger_span_still_tears_down():
    events = destroy_chain(_obj(16))
    assert ("delete", "second_buffer", 16) in events
    events = destroy_chain(_obj(0x80))
    assert ("delete", "second_buffer", 0x80) in events


def test_null_begin_size_stays_unread():
    obj = CompositeObject(first_chunk=["a"], first_count=1,
                          second_cap_size=True)
    events = destroy_chain(obj)
    assert not any(e[0] == "delete" and e[1] == "second_buffer"
                   for e in events)


if __name__ == "__main__":
    test_buffer_below_second_chunk_range_refused()
    test_exact_and_larger_span_still_tears_down()
    test_null_begin_size_stays_unread()
    print("ok")
