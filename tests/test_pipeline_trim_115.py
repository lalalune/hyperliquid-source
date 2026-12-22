"""Tests for the node #115 pipeline prologue + trim (tools/pipeline_trim_115.py).

Run directly: python3 tests/test_pipeline_trim_115.py
(pytest is not installed on this VM; the file runs its checks under
plain python3 via the __main__ runner below, as in the recent RE-001
packets.)
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from pipeline_trim_115 import (  # noqa: E402
    PipelineTrimError, pipeline_prologue, trim_trailing_empty_groups)

E = (0, 0)  # empty group: begin == end


def check(name, got, want):
    assert got == want, "%s: got %r, want %r" % (name, got, want)
    print("ok:", name)


def expect_error(name, fn):
    try:
        fn()
    except PipelineTrimError:
        print("ok:", name)
        return
    raise AssertionError("%s: expected PipelineTrimError" % name)


def test_trim():
    check("last non-empty keeps count",
          trim_trailing_empty_groups(3, [(0, 8), (8, 16), (16, 24)]), 3)
    check("one trailing empty drops one",
          trim_trailing_empty_groups(3, [(0, 8), (8, 16), E]), 2)
    check("three trailing empties drop three",
          trim_trailing_empty_groups(4, [(0, 8), E, E, E]), 1)
    check("all empty trims to zero",
          trim_trailing_empty_groups(3, [E, E, E]), 0)
    check("single empty trims to zero",
          trim_trailing_empty_groups(1, [E]), 0)
    check("zero count returns zero",
          trim_trailing_empty_groups(0, []), 0)
    check("negative count stored as-is",
          trim_trailing_empty_groups(-2, []), -2)
    check("begin past end is not empty",
          trim_trailing_empty_groups(2, [(0, 8), (16, 8)]), 2)
    check("empty middle group does not stop the scan",
          trim_trailing_empty_groups(3, [(0, 8), E, (16, 24)]), 3)
    expect_error("short list guarded",
                 lambda: trim_trailing_empty_groups(3, [(0, 8)]))
    # The count is the signed dword at +0x10: read at native width,
    # a raw 0xffffffff is -1 and bits above the dword do not count.
    check("raw 0xffffffff count is -1",
          trim_trailing_empty_groups(0xFFFFFFFF, []), -1)
    # SUB EDX,1 then JS at 0x5f6bc30 observes the wrapped sign bit.
    for count in (-(1 << 31), 0x80000000, 0x180000000, -0x180000000):
        expect_error("pre-base group read for %#x" % count,
                     lambda: trim_trailing_empty_groups(count, [E]))
    check("INT32_MIN + 1 returns without accessing groups",
          trim_trailing_empty_groups(0x80000001, []), -0x7fffffff)
    expect_error("INT32_MAX requires groups",
                 lambda: trim_trailing_empty_groups(0x7fffffff, []))
    check("negative begin aliases the largest qword",
          trim_trailing_empty_groups(1, [(-1, (1 << 64) - 1)]), 0)
    check("distinct high dwords remain distinct",
          trim_trailing_empty_groups(1, [(0, 1 << 32)]), 1)
    check("count above dword width wraps to low dword",
          trim_trailing_empty_groups((1 << 32) + 2, [(0, 8), E]), 1)
    check("begin/end compared at qword width",
          trim_trailing_empty_groups(2, [(0, 8), ((1 << 64) + 8, 8)]), 1)


def test_pipeline():
    steps = []
    expect_error("pre-base read stops the pipeline model",
                 lambda: pipeline_prologue(0x80000000, [], 1, steps))
    check("no later calls after the unsupported read", steps, [("0x5f6b660",)])
    _, seq, _ = pipeline_prologue(0x80000001, [], 1)
    check("0x5f9c7b0 receives sign-extended negative dword",
          seq[4], ("0x5f9c7b0", -0x7fffffff))
    groups = [(0, 8), (8, 16), E]
    trimmed, seq, final = pipeline_prologue(3, groups, 0, steps=[])
    check("pipeline trimmed count", trimmed, 2)
    check("pipeline call order", [s[0] for s in seq],
          ["0x5f6b660", "trim", "0x5f79580", "0x5f870a0", "0x5f9c7b0",
           "0x5f801f0", "0x5f6bc90", "0x5f6d700", "tail 0x5f880b0"])
    check("0x5f9c7b0 receives trimmed count",
          [s for s in seq if s[0] == "0x5f9c7b0"], [("0x5f9c7b0", 2)])
    check("flag clear takes the 0x5f6d700 path", final, "via-0x5f6d700")
    trimmed, seq, final = pipeline_prologue(3, groups, 1, steps=[])
    check("flag set skips 0x5f6d700", "0x5f6d700" in [s[0] for s in seq],
          False)
    check("flag set tails direct", final, "tail-direct")
    check("flag set still trims", trimmed, 2)
    # The flag at arg2 + 0x193 is one byte: 256 reads as flag 0 and
    # takes the 0x5f6d700 path, while 257 reads as flag 1.
    trimmed, seq, final = pipeline_prologue(3, groups, 256, steps=[])
    check("flag 256 is byte 0", final, "via-0x5f6d700")
    trimmed, seq, final = pipeline_prologue(3, groups, 257, steps=[])
    check("flag 257 is byte 1", final, "tail-direct")
    trimmed, seq, final = pipeline_prologue(2, [E, E], 0, steps=[])
    check("all-empty pipeline trims to zero", trimmed, 0)
    check("all-empty 0x5f9c7b0 arg is zero",
          [s for s in seq if s[0] == "0x5f9c7b0"], [("0x5f9c7b0", 0)])

    # Count/begin/end/flag are exact native fields: bool and int
    # subclasses are refused, including a subclass whose __and__
    # aliases the width mask to a different value (a count spelled
    # 3 reporting 0, a begin spelled 0 reporting 8, a flag spelled
    # 0 reporting 1).
    class Alias(int):
        def __new__(cls, spelled, reported):
            obj = int.__new__(cls, spelled)
            obj.reported = reported
            return obj

        def __and__(self, other):
            return self.reported

    expect_error("bool count refused",
                 lambda: trim_trailing_empty_groups(True, [(0, 8)]))
    expect_error("subclass count refused",
                 lambda: trim_trailing_empty_groups(
                     Alias(3, 3), [(0, 8), (8, 16), E]))
    expect_error("aliasing count refused",
                 lambda: trim_trailing_empty_groups(
                     Alias(3, 0), [(0, 8), (8, 16), E]))
    expect_error("aliasing begin refused",
                 lambda: trim_trailing_empty_groups(1, [(Alias(0, 8), 8)]))
    expect_error("aliasing end refused",
                 lambda: trim_trailing_empty_groups(1, [(8, Alias(8, 0))]))
    expect_error("bool flag refused",
                 lambda: pipeline_prologue(1, [(0, 8)], True, steps=[]))
    expect_error("aliasing flag refused",
                 lambda: pipeline_prologue(
                     1, [(0, 8)], Alias(0, 1), steps=[]))


def test_packet():
    here = os.path.join(os.path.dirname(__file__), "..",
                         "research", "work-items",
                         "RE-001-pipeline-trim-115")
    records = json.load(open(os.path.join(here, "records.json")))
    check("packet census trim calls",
          records["census"]["trim"]["direct_calls"], ["0x5f884c9"])
    check("packet census pipeline tails",
          records["census"]["pipeline"]["tail_jumps"], ["0x5f8857c"])
    check("packet windows", sorted(records["windows"]),
          ["pipeline", "trim"])


def test_exact_group_shapes():
    # A dict/str/bytes container spells the group list with its
    # keys/characters/byte values, and a bytes/list/dict entry
    # spells begin/end by unpacking: all refuse on the arm
    # that reads them.
    for bad in ({0: E, 1: (0, 8)}, "ab", b"ab", None):
        expect_error("groups container shape %r" % (bad,),
                     lambda bad=bad: trim_trailing_empty_groups(2, bad))
    for bad in (b"\x00\x08", [0, 8], {0: 8, 8: 0}, (0, 8, 0)):
        expect_error("group entry shape %r" % (bad,),
                     lambda bad=bad: trim_trailing_empty_groups(
                         1, [bad]))
    check("tuple groups accepted",
          trim_trailing_empty_groups(2, ((0, 8), E)), 1)
    # Entries the scan never reaches stay unread: the last
    # group is non-empty, so the malformed first entry is
    # never consulted.
    check("unreached entry unread",
          trim_trailing_empty_groups(2, ["unread", (0, 8)]), 2)
    # A non-positive count never reads the group list at all.
    check("negative count leaves groups unread",
          trim_trailing_empty_groups(-2, "unread"), -2)
    check("zero count leaves groups unread",
          trim_trailing_empty_groups(0, None), 0)
    # The step record must be an exact list before any call is
    # recorded into it.
    for bad_steps in ((), "steps", {}):
        expect_error("steps shape %r" % (bad_steps,),
                     lambda bad_steps=bad_steps: pipeline_prologue(
                         1, [(0, 8)], 0, steps=bad_steps))
    # The step record must not alias the group list: recording
    # calls onto it pollutes the returned sequence with the
    # (begin, end) entries and destroys the caller's groups.
    aliased = [(0, 8), (8, 16), E]
    expect_error("steps aliasing groups refused",
                 lambda: pipeline_prologue(3, aliased, 0, steps=aliased))
    check("aliased groups left untouched", aliased, [(0, 8), (8, 16), E])


def main():
    test_trim()
    test_pipeline()
    test_exact_group_shapes()
    test_packet()
    print("ALL MODEL TESTS PASSED")


if __name__ == "__main__":
    main()
