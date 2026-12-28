#!/usr/bin/env python3
"""Capacity-span checks for the 0x5d516f0 element teardown."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from element_teardown_115 import destroy_loop_vector  # noqa: E402


def _string(ptr):
    return {"ptr": ptr, "cap": 7, "cap_addr": ptr + 0x1000}


def _vector(count, cap):
    return {"begin": 0x1000, "end": 0x1000 + count * 0x28, "cap": cap,
            "elements": [{"string_0x08": _string(0x9000 + i * 0x100)}
                         for i in range(count)]}


def _refused(count, cap):
    try:
        destroy_loop_vector(_vector(count, cap), 0x28, ("string_0x08",))
    except ValueError:
        return
    raise AssertionError("cap before end accepted: %r" % (cap,))


def test_capacity_before_end_refused():
    _refused(1, 0x1000)
    _refused(1, 0x1010)
    _refused(1, 0x1027)
    _refused(2, 0x1028)
    _refused(0, 0x0FF0)


def test_exact_and_larger_capacity_still_tears_down():
    deletes, _ = destroy_loop_vector(_vector(1, 0x1028), 0x28,
                                     ("string_0x08",))
    assert deletes == [(0x9000, 8), (0x1000, 0x28)]
    deletes, _ = destroy_loop_vector(_vector(2, 0x1100), 0x28,
                                     ("string_0x08",))
    assert deletes[-1] == (0x1000, 0x100)


def test_null_begin_capacity_stays_unread():
    deletes, _ = destroy_loop_vector(
        {"begin": 0, "end": 0, "cap": True, "elements": []}, 0x28, ())
    assert deletes == []


if __name__ == "__main__":
    test_capacity_before_end_refused()
    test_exact_and_larger_capacity_still_tears_down()
    test_null_begin_capacity_stays_unread()
    print("ok")
