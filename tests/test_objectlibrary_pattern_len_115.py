"""Regression tests for PatternEntry.pattern_len (+0x28) handling in
tools/objectlibrary_registry_115.py (0x61f8670 / 0x61f8430).

Pinned by research/work-items/RE-001-objectlibrary-registry-115/:
- pattern-match-61f8670.objdump.txt 0x61f868f: primary pattern passes
  `mov 0x28(%rdi),%rdx` (`entry.pattern_len`) as %rdx to 0x61f8430.
- pattern-match-61f8670.objdump.txt 0x61f86c1: each +0x30 subpattern
  passes `mov 0x8(%rbx),%rdx` (`len(sub)`) as %rdx to 0x61f8430.
- str-match-61f8430.objdump.txt 0x61f8444..0x61f858f: compares plen
  (%rdx) against qlen (%r8), adds entry.offset + plen mod 2**64,
  requires min(qlen, plen) == len(pattern), and starts pos at plen.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import objectlibrary_registry_115 as mod


def main():
    checks = 0

    # 1. Empty elements vector (0x61f8580): checks plen == qlen AND
    #    len(pattern) == qlen; mismatched pattern_len must reject.
    pe = mod.PatternEntry("foo")
    pe.pattern_len = 2
    assert pe.matches("foo") is False
    pe.pattern_len = 3
    assert pe.matches("foo") is True
    # 64-bit masking of +0x28 field
    pe.pattern_len = (1 << 64) + 3
    assert pe.matches("foo") is True
    checks += 3

    # 2. Non-empty elements, plen == qlen (0x61f845c -> 0x61f8550):
    #    enters the equal-length exact-match branch where len(pattern) != qlen
    #    rejects even when query starts with pattern + elements.
    pe2 = mod.PatternEntry("foo")
    pe2.elements = [mod.SubPattern("bar", 2)]
    pe2.pattern_len = 6  # equals len("foobar")
    assert pe2.matches("foobar") is False
    # Restoring pattern_len to 3 matches prefix "foo" + element "bar".
    pe2.pattern_len = 3
    assert pe2.matches("foobar") is True
    checks += 2

    # 3. Non-empty elements, plen != qlen and plen != len(pattern)
    #    (0x61f8475..0x61f84d1): r12 = min(qlen, plen) != len(pattern) rejects.
    pe3 = mod.PatternEntry("foo")
    pe3.elements = [mod.SubPattern("bar", 2)]
    pe3.pattern_len = 2  # r12 = min(6, 2) = 2 != 3
    assert pe3.matches("foobar") is False
    pe3.pattern_len = 4  # r12 = min(6, 4) = 4 != 3
    assert pe3.matches("foobar") is False
    checks += 2

    # 4. Non-empty elements, wrapped (offset + plen) with plen > qlen and
    #    qlen == len(pattern): r12 == pat_len passes prefix compare, then
    #    pos starts at plen (> qlen) per 0x61f8444 and fails elem_match.
    pe4 = mod.PatternEntry("ab")
    pe4.elements = [mod.SubPattern("", 0)]
    pe4.pattern_len = 5
    pe4.offset = (1 << 64) - 5  # (offset + 5) mod 2**64 == 0 <= qlen=2
    assert pe4.matches("ab") is False
    checks += 1

    # 5. +0x30 subpatterns use len(sub) (0x61f86c1), NOT entry.pattern_len:
    #    even when primary pattern_len mismatches, a matching subpattern succeeds.
    pe5 = mod.PatternEntry("foo")
    pe5.elements = [mod.SubPattern("bar", 2)]
    pe5.pattern_len = 99
    pe5.subpatterns = ["foo"]
    assert pe5.matches("foobar") is True
    checks += 1

    print("all %d pattern_len checks passed" % checks)


if __name__ == "__main__":
    main()
