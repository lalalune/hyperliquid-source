#!/usr/bin/env python3
"""Exact-integer width checks for tools/compaction_dump_66e0_115.py."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import compaction_dump_66e0_115 as m

checks = 0
def eq(got, want, name):
    global checks; checks += 1
    assert got == want, "%s: got %r want %r" % (name, got, want)

class Evil(int):
    def __and__(self, other):
        return 0xDEAD

# Normal exact-int behaviour / masking unchanged
eq(m.u64(5), 5, "u64 small")
eq(m.u64(-1), (1 << 64) - 1, "u64 wrap")
eq(m.u64(1 << 64), 0, "u64 overflow mask")
eq(m.i64(5), 5, "i64 small")
eq(m.i64((1 << 64) - 1), -1, "i64 sign")
eq(m.i64(1 << 63), -(1 << 63), "i64 min")
eq(m.u64_to_double(5), 5.0, "u64_to_double small")
eq(m.u64_to_double((1 << 64) - 1), float(1 << 64), "u64_to_double max")
eq(m.to_decimal(0), "0", "to_decimal zero")
eq(m.to_decimal(123456789), "123456789", "to_decimal")
eq(m.to_decimal(-1), str((1 << 64) - 1), "to_decimal wrap")

for fn in (m.u64, m.i64, m.u64_to_double, m.to_decimal):
    for bad in (True, False, 1.5, 5.0, Evil(5), "5", None):
        checks += 1
        try:
            fn(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("%s accepted %r" % (fn.__name__, bad))

print("ALL %d CHECKS PASSED" % checks)
