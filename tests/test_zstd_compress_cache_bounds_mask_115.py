"""Bounds of zstd params 1005..1016 (0x6211848..0x6211892).

The lookup selects a row by bit = 1 << (param - 0x3ed). The masks are
read from the committed excerpt, so the expected rows do not come from
the model's own table.
"""

import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from zstd_compress_cache_115 import bounds_for, set_parameter

EXCERPT = os.path.join(
    ROOT, "research", "work-items", "RE-001-zstd-compress-cache-115",
    "bounds-62117e0.objdump.txt")


def _immediate(text, address, mnemonic):
    match = re.search(r"^ %x:\t[^\t]*\t%s\s+\$0x([0-9a-f]+),%%eax"
                      % (address, mnemonic), text, re.M)
    assert match, hex(address)
    return int(match.group(1), 16)


def test_bounds_follow_the_binary_masks():
    with open(EXCERPT) as handle:
        text = handle.read()
    bool_mask = _immediate(text, 0x6211856, "test")
    switch_mask = _immediate(text, 0x6211867, "and")
    for param in range(1005, 1017):
        bit = 1 << (param - 0x3ED)
        if bit & bool_mask:
            row = (0, 0, 1)
        elif bit & switch_mask:
            row = (0, 0, 2)
        else:
            row = (0, 0x400, 0x20000)
        assert bounds_for(param) == row, param


def test_setter_accepts_and_rejects_at_the_binary_bounds():
    cases = (
        (1010, 0x8C, (0, 1, 2), (-1, 3)),
        (1013, 0xB0, (0, 1, 2), (-1, 3, 0x400)),
        (1015, 0xC8, (0, 0x400, 0x20000), (1, 2, 0x3FF, 0x20001)),
        (1016, 0xD0, (0, 1, 2), (-1, 3, 0x400)),
    )
    for param, offset, accepted, rejected in cases:
        for value in accepted:
            ctx = {}
            assert set_parameter(ctx, param, value) == value, (param, value)
            assert ctx["params"] == {offset: value}, (param, value)
        for value in rejected:
            ctx = {}
            assert set_parameter(ctx, param, value) == -42, (param, value)
            assert ctx["params"] == {}, (param, value)


if __name__ == "__main__":
    test_bounds_follow_the_binary_masks()
    test_setter_accepts_and_rejects_at_the_binary_bounds()
    print("all tests passed")
