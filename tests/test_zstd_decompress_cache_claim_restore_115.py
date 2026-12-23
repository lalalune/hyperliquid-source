"""Regression test: a failed DCtx factory must not poison a cache slot.

Run: python3 tests/test_zstd_decompress_cache_claim_restore_115.py
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from zstd_decompress_cache_115 import SeedState, build_table, claim


def main():
    table = build_table(4)

    def failing_create():
        raise MemoryError("DCtx allocation failed")

    try:
        claim(table, 3, SeedState(1), failing_create)
    except MemoryError:
        pass
    else:
        raise AssertionError("factory failure was swallowed")

    # The slot is claimable again: the retry wins the shared slot
    # (index 3), it does not read as contended (index -1).
    shared = object()
    obj, index = claim(table, 3, SeedState(1), lambda: shared)
    assert index == 3, index
    assert obj is shared
    assert table.entries[3].obj is shared

    # And the now-populated slot still contends normally afterwards.
    private = object()
    obj2, index2 = claim(table, 3, SeedState(1), lambda: private)
    assert index2 == -1 and obj2 is private

    print("all tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
