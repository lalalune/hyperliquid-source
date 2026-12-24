"""Regression tests for native-width ttl, 32-bit PatternEntry mode, mode-4
tail dot count, and null-pointer filter fallback in tools/register_ttl_objects_115.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import register_ttl_objects_115 as m  # noqa: E402

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    assert cond, label


# 1. Signed 32-bit ttl in TtlCompactionFilterFactory (0x62057be mov %esi,0x20(%rdi))
#    and TtlCompactionFilter (0x6202a43 mov %esi,0x30(%rdi)).
check(m.TtlCompactionFilterFactory(ttl=0xFFFFFFFF).ttl == -1,
      "CFF wraps 0xFFFFFFFF to signed 32-bit -1")
check(m.TtlCompactionFilterFactory(ttl=(1 << 32) + 3600).ttl == 3600,
      "CFF wraps (1<<32)+3600 to 3600")
check(m.TtlCompactionFilter(ttl=0x80000000).ttl == -(1 << 31),
      "CF wraps 0x80000000 to INT32_MIN")
check(m.TtlCompactionFilter(ttl=(1 << 32) + 60).ttl == 60,
      "CF wraps (1<<32)+60 to 60")

# 2. 64-bit null pointer fallback in TtlCompactionFilter (0x6202a36 test %rcx,%rcx; cmove %rax,%rcx).
cf_zero = m.TtlCompactionFilter(filter_=0, owned="owned-filter")
check(cf_zero.filter == "owned-filter", "CF filter_=0 falls back to owned")
cf_wrap = m.TtlCompactionFilter(filter_=1 << 64, owned="owned-filter")
check(cf_wrap.filter == "owned-filter", "CF filter_=1<<64 wraps to null and falls back to owned")

# 3. 32-bit uint32_t mode wrap in PatternEntry._elem_match and matches().
pe2 = m.PatternEntry("X")
pe2.elements = [("://test", (1 << 32) + 2)]
check(pe2.matches("X://test"), "mode (1<<32)+2 wraps to 2 and matches exact tail")
check(not pe2.matches("X://test-extra"), "mode (1<<32)+2 rejects trailing garbage")

pe3 = m.PatternEntry("X")
pe3.elements = [(":", (1 << 32) + 3)]
check(pe3.matches("X:42"), "mode (1<<32)+3 wraps to 3 and accepts ASCII digits")
check(not pe3.matches("X:42x"), "mode (1<<32)+3 rejects non-digits")

# 4. Mode-4 tail matches str-match 0x61f8430: at most one '.', at least one ASCII digit.
pe4 = m.PatternEntry("X")
pe4.elements = [(":", 4)]
check(pe4.matches("X:3.14"), "mode 4 accepts single decimal dot")
check(pe4.matches("X:.5"), "mode 4 accepts leading dot with digit")
check(pe4.matches("X:5."), "mode 4 accepts trailing dot with digit")
check(not pe4.matches("X:."), "mode 4 rejects bare dot with no digit")
check(not pe4.matches("X:1.2.3"), "mode 4 rejects multiple dots")
check(not pe4.matches("X:-1.2.3"), "mode 4 rejects negative multiple dots")

print("%d checks passed" % CHECKS)
