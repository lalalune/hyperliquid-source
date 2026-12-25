"""Observe the checked-in model, including the Python-only exception case."""
from zstd_decompress_cache_115 import SeedState, build_table, claim


def fail():
    raise MemoryError


for factory in (lambda: None, fail):
    table = build_table(4)
    slot = table.entries[3]
    try:
        first = claim(table, 3, SeedState(1), factory)
        assert factory is not fail and first == (None, 3)
    except MemoryError:
        assert factory is fail
        first = "MemoryError"
    assert slot.claim is None and slot.obj is None
    private = object()
    retry = claim(table, 3, SeedState(1), lambda: private)
    assert retry == (private, -1) and slot.obj is None
    print(first, "retry before release", retry[1])
