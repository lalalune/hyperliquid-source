#!/usr/bin/env python3
"""Capacity-below-size checks for the systemclock_installers options vector."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from systemclock_installers_115 import OptionsVector  # noqa: E402


def _vec(capacity, count):
    vec = OptionsVector()
    vec.records = [{"name": "x", "ptr1": 1, "ptr2": 2, "heap": False}
                   for _ in range(count)]
    vec.capacity = capacity
    return vec


def test_capacity_below_size_refused_without_appending():
    for capacity, count in ((0, 2), (1, 3), (-1, 0)):
        vec = _vec(capacity, count)
        try:
            vec.append("y", 1, 2)
        except ValueError:
            pass
        else:
            raise AssertionError("capacity below size accepted")
        assert len(vec.records) == count
        assert vec.capacity == capacity


def test_capacity_above_max_refused():
    vec = _vec(OptionsVector.MAX_CAPACITY + 1, 0)
    try:
        vec.append("y", 1, 2)
    except ValueError:
        pass
    else:
        raise AssertionError("capacity above MAX_CAPACITY accepted")
    assert vec.records == []


def test_grow_capacity_below_size_refused():
    vec = _vec(1, 3)
    try:
        vec.grow()
    except ValueError:
        pass
    else:
        raise AssertionError("grow below size accepted")


def test_full_and_spare_capacity_still_append():
    vec = _vec(2, 2)
    vec.append("y", 1, 2)
    assert len(vec.records) == 3 and vec.capacity == 4
    vec = _vec(4, 1)
    vec.append("y", 1, 2)
    assert len(vec.records) == 2 and vec.capacity == 4


if __name__ == "__main__":
    test_capacity_below_size_refused_without_appending()
    test_capacity_above_max_refused()
    test_grow_capacity_below_size_refused()
    test_full_and_spare_capacity_still_append()
    print("ok")
