"""Regression tests for native operand-width semantics in tools/objectlibrary_registry_115.py."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import objectlibrary_registry_115 as mod


def main():
    checks = 0

    # 1. str-match 0x61f8550 tests +0x48 flag as 1 byte (cmpb $0x0,0x48(%rdi))
    pe = mod.PatternEntry("abc")
    pe.elements = [mod.SubPattern("def", 2)]
    pe.flag = 0x100  # low byte 0 -> equal-length query must be rejected
    assert pe.matches("abc") is False
    pe.flag = 0x101  # low byte 1 -> equal-length query accepted
    assert pe.matches("abc") is True
    checks += 2

    # 2. elem-match 0x61f82a0..0x61f82cf and str-match 0x61f84f6 use 32-bit mode (%edx/%r13d)
    pe2 = mod.PatternEntry("a")
    pe2.elements = [mod.SubPattern(":", (1 << 32) | 3), mod.SubPattern("x", (1 << 32) | 2)]
    assert pe2.matches("a:123x") is True
    assert pe2.matches("a:badx") is False
    checks += 2

    # 3. str-match 0x61f8465..0x61f846f computes (offset + plen) unsigned mod 2**64
    pe3 = mod.PatternEntry("abc")
    pe3.elements = [mod.SubPattern("z", 2)]
    pe3.offset = -1  # 0xffffffffffffffff + 3 wraps mod 2**64 to 2 <= len("abcz")=4
    assert pe3.matches("abcz") is True
    pe3.offset = (1 << 64) + 5  # low 64 bits = 5 -> 5 + 3 = 8 > 4 -> False
    assert pe3.matches("abcz") is False
    checks += 2

    print("all %d width checks passed" % checks)


if __name__ == "__main__":
    main()
