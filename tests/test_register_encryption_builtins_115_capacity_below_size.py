#!/usr/bin/env python3
"""Capacity-below-size checks for the register_encryption_builtins growable vector."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from register_encryption_builtins_115 import GrowableVector  # noqa: E402


def _vec(capacity, count):
    vec = GrowableVector()
    vec.items = [object() for _ in range(count)]
    vec.capacity = capacity
    return vec


def test_capacity_below_size_refused_without_appending():
    for capacity, count in ((0, 2), (1, 3), (-1, 0)):
        vec = _vec(capacity, count)
        try:
            vec.append(object())
        except ValueError:
            pass
        else:
            raise AssertionError("capacity below size accepted")
        assert len(vec.items) == count
        assert vec.capacity == capacity


def test_full_and_spare_capacity_still_append():
    vec = _vec(2, 2)
    vec.append(object())
    assert len(vec.items) == 3 and vec.capacity == 4
    vec = _vec(4, 1)
    vec.append(object())
    assert len(vec.items) == 2 and vec.capacity == 4


if __name__ == "__main__":
    test_capacity_below_size_refused_without_appending()
    test_full_and_spare_capacity_still_append()
    print("ok")
