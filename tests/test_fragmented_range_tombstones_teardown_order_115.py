"""Regression: the host 0x5f0a3d0 tears the old cache down last.

0x5f0a53b..0x5f0a548 destroys the temp iterator and
0x5f0a54b..0x5f0a55d frees the scratch array; only then does
0x5f0a562 load the old cache from owner+0xce0, and 0x5f0a570..0x5f0a69b
tear it down, ending in the tail jump to operator delete(old, 0xe8).
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import fragmented_range_tombstones_115 as m  # noqa: E402

FIELDS = {"+0x10": 1, "+0x31": 0, "+0x60": 2, "+0x6c": 3, "+0xc58": 4}


def _rebuild(old, registry):
    owner = m.Owner(FIELDS, already_built=False, old_cache=old)
    trace, new_cache = m.construct_fragmented_range_tombstones(
        owner, lambda it: m.TombstoneCache(), registry)
    assert owner.cache is new_cache
    return trace


def test_ready_old_cache_torn_down_last():
    calls = []
    old = m.TombstoneCache(index_entries=[(5, 9)], ready=True)
    trace = _rebuild(old, {9: calls.append})
    assert calls == [5]
    for step in ("destroy_iterator", "free_scratch"):
        assert trace.count(step) == 1
        assert trace.index(step) < trace.index("ready_sort")
        assert trace.index(step) < trace.index(("entry_dtor", 5, 9))
    assert trace[-1] == "delete_cache"


def test_not_ready_old_cache_torn_down_last():
    trace = _rebuild(m.TombstoneCache(), {})
    assert trace[-4:] == ["destroy_iterator", "free_scratch",
                          "free_index_array", "delete_cache"]


if __name__ == "__main__":
    test_ready_old_cache_torn_down_last()
    test_not_ready_old_cache_torn_down_last()
    print("2 teardown order tests passed")
