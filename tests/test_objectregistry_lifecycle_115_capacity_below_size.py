#!/usr/bin/env python3
"""Capacity-below-size checks for the objectregistry shared-ptr vector."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from objectregistry_lifecycle_115 import (  # noqa: E402
    MAX_VECTOR_CAPACITY, SharedPtr, SharedPtrVector)


def _vec(capacity, count):
    vec = SharedPtrVector()
    vec.items = [SharedPtr(None, None) for _ in range(count)]
    vec.capacity = capacity
    return vec


def test_capacity_below_size_refused_without_appending():
    for capacity, count in ((0, 2), (1, 3), (-1, 0)):
        vec = _vec(capacity, count)
        try:
            vec.append(SharedPtr(None, None))
        except ValueError:
            pass
        else:
            raise AssertionError("capacity below size accepted")
        assert len(vec.items) == count
        assert vec.capacity == capacity
        assert vec.events == []


def test_capacity_above_max_refused():
    vec = _vec(MAX_VECTOR_CAPACITY + 1, 0)
    try:
        vec.append(SharedPtr(None, None))
    except ValueError:
        pass
    else:
        raise AssertionError("capacity above maximum accepted")
    assert vec.items == []


def test_full_and_spare_capacity_still_append():
    vec = _vec(2, 2)
    vec.append(SharedPtr(None, None))
    assert len(vec.items) == 3 and vec.capacity == 4
    vec = _vec(4, 1)
    vec.append(SharedPtr(None, None))
    assert len(vec.items) == 2 and vec.capacity == 4


if __name__ == "__main__":
    test_capacity_below_size_refused_without_appending()
    test_capacity_above_max_refused()
    test_full_and_spare_capacity_still_append()
    print("ok")
