"""Regression: the level label at 0x5efa010 is a signed 32-bit decimal.

main.txt 0x5efa12d loads the map key as a dword, 0x5efa130 compares it
with -1 as a dword, and 0x5efa139..0x5efa144 split it into a sign bit and
a 32-bit magnitude.  The digits follow a '-' fill (0x5efa1e2), and "L" is
inserted at the front (0x5efa34a).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from compaction_consumer_a010_115 import emit_compaction_stats, label_for


def test_negative_marker_has_sign_and_magnitude():
    assert label_for(-2) == "L-2"
    assert label_for(-10) == "L-10"
    assert label_for(-12345) == "L-12345"
    # neg leaves 0x80000000 in place; the digits read it as unsigned.
    assert label_for(-(1 << 31)) == "L-2147483648"


def test_marker_is_read_as_a_dword():
    assert label_for(0xFFFFFFFF) == "Sum"
    assert label_for(0xFFFFFFFE) == "L-2"
    assert label_for(0x80000000) == "L-2147483648"
    assert label_for((1 << 32) + 7) == "L7"


def test_non_negative_labels_are_unchanged():
    assert label_for(-1) == "Sum"
    for marker in (0, 9, 10, 99, 100, 999, 1000, 9999, 10000, 99999,
                   1000000, 10000000, 100000000, 1000000000, (1 << 31) - 1):
        assert label_for(marker) == "L" + str(marker)


def test_emitted_key_uses_the_signed_label():
    assert emit_compaction_stats({-2: {1: 3.0}}) == {
        "compaction.L-2.NumFiles": "3.000000"}


def main():
    tests = [test_negative_marker_has_sign_and_magnitude,
             test_marker_is_read_as_a_dword,
             test_non_negative_labels_are_unchanged,
             test_emitted_key_uses_the_signed_label]
    for fn in tests:
        fn()
        print("PASS", fn.__name__)
    print("ALL TESTS PASSED (%d)" % len(tests))


if __name__ == "__main__":
    main()
