"""Regression test for MemTable::ConstructFragmentedRangeTombstones (0x5f0a3d0) cleanup & install order.

host-5f0a3d0.objdump.txt:
  0x5f0a53b..0x5f0a548: destroy temporary iterator
  0x5f0a54b..0x5f0a55d: free scratch array
  0x5f0a562..0x5f0a569: load old cache from owner+0xce0 and install new cache
  0x5f0a570..0x5f0a69b: tear down old cache and tail-jump to operator delete(old, 0xe8)
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import fragmented_range_tombstones_115 as m


def test_cleanup_before_install_and_old_cache_teardown():
    fields = {"+0x10": "user_cmp", "+0x31": 0, "+0x60": "f60",
              "+0x6c": "f6c", "+0xa58": "rep", "+0xc58": "c58"}
    old = m.TombstoneCache(index_entries=[(5, 9)], ready=True)
    observed = []
    owner = m.Owner(fields, already_built=False, old_cache=old)
    new_box = []

    def build_cache(it):
        c = m.TombstoneCache()
        new_box.append(c)
        return c

    def on_teardown(arg):
        observed.append((arg, owner.cache is new_box[0]))

    trace, new_cache = m.construct_fragmented_range_tombstones(
        owner, build_cache, {9: on_teardown})
    assert new_cache is new_box[0]
    assert owner.cache is new_cache
    idx_di = trace.index("destroy_iterator")
    idx_fs = trace.index("free_scratch")
    idx_ic = trace.index("install_cache")
    idx_td = trace.index("ready_sort")
    idx_del = trace.index("delete_cache")
    assert idx_di < idx_fs < idx_ic < idx_td < idx_del, trace
    assert observed == [(5, True)], observed


def test_no_old_cache_order():
    fields = {"+0x10": "user_cmp", "+0x31": 0, "+0x60": "f60",
              "+0x6c": "f6c", "+0xa58": "rep", "+0xc58": "c58"}
    owner = m.Owner(fields, already_built=False, old_cache=None)
    trace, new_cache = m.construct_fragmented_range_tombstones(
        owner, lambda it: m.TombstoneCache(), {})
    assert trace == [
        "build_iterator", "build_cache",
        "destroy_iterator", "free_scratch", "install_cache",
    ], trace
    assert owner.cache is new_cache


if __name__ == "__main__":
    test_cleanup_before_install_and_old_cache_teardown()
    test_no_old_cache_order()
    print("ALL 2 TESTS PASSED")
