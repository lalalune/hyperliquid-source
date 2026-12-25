#!/usr/bin/env python3
"""Validation in the 0x5d5a720 string-list teardown model."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from string_list_teardown_5a720_115 import (  # noqa: E402
    destroy_holder, dispose_string)

MASK64 = (1 << 64) - 1


def _raises(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("expected ValueError for %r" % (args,))


def test_qword_counts_and_malformed_inputs():
    assert destroy_holder([], "heap", -1)[-1] == ("free_buffer", MASK64 - 7)
    _raises(destroy_holder, [], "heap", 1.5)
    _raises(destroy_holder, [], "heap", True)
    assert destroy_holder([], "heap", 1 << 64)[-1] == ("free_buffer", 0)


def test_buffer_span_wraps_at_qword_width():
    ops = destroy_holder([], "heap", 1 << 61)
    assert ("memset_buffer", 0) in ops
    assert ("free_buffer", 0) in ops


def test_unknown_begin_raises_instead_of_skipping_the_free():
    _raises(destroy_holder, [], "Heap", 1)
    _raises(destroy_holder, [], 1, 0)
    # 0x5d5a791 loads the begin pointer as a qword, so a zero is the null pointer.
    assert destroy_holder([], 0, 0) == destroy_holder([], None, 0)


def test_capacity_and_inline_are_validated():
    assert dispose_string({"inline": False, "capacity": -1}) == 0
    _raises(dispose_string, {"inline": False, "capacity": 1.5})
    _raises(dispose_string, {"inline": "yes", "capacity": 15})
    assert dispose_string({"inline": False, "capacity": MASK64}) == 0
    assert dispose_string({"inline": True, "capacity": 15}) is None
