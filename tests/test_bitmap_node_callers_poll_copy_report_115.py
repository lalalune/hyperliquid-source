"""The poll-copy 0x61841a0 report arm never copies the poll result.

poll-copy-61841a0.objdump.txt: with a zero result byte and both arg2
qwords zero, the "Cannot find the meta block" report is constructed in
the caller's result slot (mov %rbx,%rdi, 0x618422f; call 0x6184256).
Both exits of that arm (je 0x6184263, jmp 0x618426a) go to 0x61841f1,
which is after the copy block 0x61841da..0x61841ed.
"""

import os
import sys

sys.path.insert(0, os.environ.get("HL_TOOLS_DIR") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "tools"))

from bitmap_node_callers_115 import poll_copy


def test_report_arm_does_not_copy():
    assert poll_copy(0, 0, 0) == "report"
    # cmpb (0x61841cd) and cmpq (0x61841d3, 0x6184210) operand widths.
    assert poll_copy(0x100, 2 ** 64, 2 ** 64) == "report"


def test_copy_arm_unchanged():
    assert poll_copy(1, 0, 0) == "copy"
    assert poll_copy(0, 1, 0) == "copy"
    assert poll_copy(0, 0, 1) == "copy"


if __name__ == "__main__":
    test_report_arm_does_not_copy()
    test_copy_arm_unchanged()
    print("poll-copy report arm tests OK")
