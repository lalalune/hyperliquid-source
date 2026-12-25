"""Tests for the node #115 stats-snapshot refresh model (0x5eef8a0).

Target-grounded expectations: the foreground/background intervals
and their duration factors, the refresh boundary (delta > allowed), the
first-differing-link chain walks, the snapshot fill fields and
name format, the string move, the publish-copy independence,
the null-subobject early return, and the full refresh step on
both paths. Run from the repository root:

    python3 tests/test_refresh_callee_8a0_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from refresh_callee_8a0_115 import (
    CONST_MINUS1, CONST_ZERO, PRODUCE_IDENTITY, WALKER, WALKER70,
    WALKER78, budget, caller_flag, fill_snapshot, format_name,
    is_progress, move_string, publish_copy, refresh_step,
    walk_slots)

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def fresh_state(lo=100, hi=120, snapshot=None):
    return {"subobject_present": True, "counter_lo": lo,
            "counter_hi": hi, "snapshot": snapshot,
            "published": None, "no_progress": 0,
            "last_value": 0, "head": 0x5EED000}


def produce():
    return {"produce70": 11, "produce78": 22,
            "produce88": None, "produce80": None}


def test_budget():
    # 0x5eefad3..0x5eefade compares the low qword of the product
    # against the minimum interval, selecting the larger value.
    for flag, factor, floor in ((0, 500, 180_000_000), (1, 10, 10_000_000)):
        for gap in (None, 0, 100, floor // factor):
            check("fixed minimum", budget(flag, gap) == (factor, floor, floor))
        check("positive duration can extend the interval",
              budget(flag, floor // factor + 1) == (factor, floor, floor + factor))
    check("unsigned high bit in product", budget(1, 1 << 62)[2] == 1 << 63)
    check("product wraps before comparison", budget(1, 1 << 63)[2] == 10_000_000)


def test_flag_read_at_native_byte_width():
    check("zero low byte is background",
          budget(0x100, 100) == (500, 180_000_000, 180_000_000))
    check("nonzero low byte is foreground",
          budget(0x101, 100) == (10, 10_000_000, 10_000_000))
    # xor $0x1,%edx + movzbl %dl,%esi at the callers.
    check("caller flag 0x101 passes 0", caller_flag(0x101) == 0)
    check("caller flag 0x100 passes 1", caller_flag(0x100) == 1)


def test_progress_boundary():
    check("zero age skips", not is_progress(0, 200))
    check("below interval skips", not is_progress(199, 200))
    check("equal interval skips", not is_progress(200, 200))
    check("above interval collects", is_progress(201, 200))
    check("unsigned age", is_progress(1 << 63, 200))


def test_walk_slots():
    idx, val = walk_slots([WALKER, WALKER, 0x5D4D500, WALKER], WALKER)
    check("walk stops at first differing link", (idx, val) == (2, 0x5D4D500))
    idx, val = walk_slots([0x5D4D500, WALKER, WALKER], WALKER)
    check("walk dispatches the head when it differs",
          (idx, val) == (0, 0x5D4D500))
    idx, val = walk_slots([WALKER, WALKER, WALKER, WALKER], WALKER)
    check("walk falls through to the last link when all match",
          (idx, val) == (3, WALKER))
    idx, val = walk_slots([PRODUCE_IDENTITY] * 9 + [0x5D427F0],
                          PRODUCE_IDENTITY)
    check("produce walk reaches the tenth link",
          (idx, val) == (9, 0x5D427F0))


def test_fill_chains():
    idx, _v = walk_slots([WALKER70, WALKER70, 0x5D2F000], WALKER70)
    check("slot70 walk picks the third link", idx == 2)
    idx, _v = walk_slots([WALKER78] * 5, WALKER78)
    check("slot78 walk falls through to the fifth link", idx == 4)


def test_format_name():
    check("name format", format_name("db", 0x1234, 42) == "db@0x1234#42")
    check("name format zero ptr", format_name("x", 0, 1) == "x@0x0#1")


def test_format_name_pid_is_signed():
    # The pid wrapper sign-extends getpid's dword (cltq at
    # 0x60d5e91) and the filler prints it through
    # ostream::_M_insert<long> (0x5eef579), so bit 31 is a sign.
    for pid, text in ((-5, "-5"), (0xFFFFFFFB, "-5"),
                      (0x80000000, "-2147483648"),
                      (0x7FFFFFFF, "2147483647"),
                      ((1 << 32) + 42, "42")):
        check("signed pid", format_name("db", 0x1234, pid)
              == "db@0x1234#" + text)
        check("signed pid in the filled name",
              fill_snapshot(0, 0, "db", 0x1234, pid, 1, 2)["name"]
              == "db@0x1234#" + text)


def test_fill_snapshot():
    snap = fill_snapshot(41, 0x5EED000, "db", 0x1234, 42, 11, 22)
    check("fill seq increments", snap["seq"] == 42)
    check("fill start stored", snap["head"] == 0x5EED000)
    check("fill name built", snap["name"] == "db@0x1234#42")
    check("fill produce70", snap["produce70"] == 11)
    check("fill produce78", snap["produce78"] == 22)
    check("fill produce88 defaults to 0", snap["produce88"] == 0)
    check("fill produce80 defaults to -1", snap["produce80"] == -1)
    check("fill body zeroed", snap["body_zero"])
    check("fill last value zeroed", snap["last_value"] == 0)
    snap2 = fill_snapshot(0, 0, "n", 1, 2, 3, 4, produce88=7,
                          produce80=8)
    check("fill explicit produce88", snap2["produce88"] == 7)
    check("fill explicit produce80", snap2["produce80"] == 8)


def test_move_string():
    dst, src = move_string("hello")
    check("move short string", dst == "hello" and src == "")
    dst, src = move_string("a" * 40)
    check("move long string", dst == "a" * 40 and src == "")


def test_publish_copy():
    snap = fill_snapshot(0, 0x5EED000, "db", 0x1234, 42, 11, 22)
    pub = publish_copy(snap)
    check("publish copies fields", pub["seq"] == snap["seq"]
          and pub["name"] == snap["name"])
    pub["seq"] = 999
    check("publish copy is independent", snap["seq"] == 1)


def test_refresh_noop():
    state = fresh_state()
    state["subobject_present"] = False
    result = refresh_step(state, 0, iter([150, 160]), produce(),
                          "db", 0x1234, 42)
    check("null subobject returns at once", result["path"] == "noop")
    check("null subobject leaves state alone",
          state["counter_lo"] == 100 and state["published"] is None)


def test_refresh_progress():
    state = fresh_state(lo=100, hi=120)
    result = refresh_step(state, 0, iter([180_000_150, 180_000_160]), produce(),
                          "db", 0x1234, 42)
    check("progress path taken", result["path"] == "progress")
    check("progress stores value at counter_lo",
          state["counter_lo"] == 180_000_150)
    check("progress stores observed at counter_hi",
          state["counter_hi"] == 180_000_160)
    check("progress fills the snapshot",
          state["snapshot"]["name"] == "db@0x1234#42")
    check("progress snapshot seq starts at 1",
          state["snapshot"]["seq"] == 1)
    check("first clock reading stored at +0x128",
          state["snapshot"]["head"] == 180_000_150)
    check("progress snapshot last value",
          state["snapshot"]["last_value"] == 180_000_160)
    check("progress publishes a copy",
          state["published"] is not None
          and state["published"]["name"] == "db@0x1234#42")


def test_refresh_no_progress():
    snap = fill_snapshot(5, 0x5EED000, "db", 0x1234, 42, 11, 22)
    state = fresh_state(lo=100, hi=120, snapshot=snap)
    result = refresh_step(state, 1, iter([200000]), produce(),
                          "db", 0x1234, 42)
    check("no-progress path taken", result["path"] == "no-progress")
    check("no-progress counter bumped", state["no_progress"] == 1)
    check("no-progress keeps the old snapshot",
          state["snapshot"]["seq"] == 6)
    check("no-progress publishes the old snapshot",
          state["published"]["seq"] == 6)
    check("no-progress counters unchanged",
          state["counter_lo"] == 100 and state["counter_hi"] == 120)


def test_refresh_boundary():
    # Both branch encodings skip on equality. Exercise the fixed
    # interval, the scaled interval, and nonpositive durations.
    for lo, hi, allowed in ((100, 120, 10_000_000),
                            (1, 2_000_001, 20_000_000),
                            (120, 120, 10_000_000),
                            (121, 120, 10_000_000)):
        for step in (-1, 0, 1):
            state = fresh_state(lo, hi)
            start = hi + allowed + step
            times = iter([start, start + 1])
            result = refresh_step(state, 1, times, produce(), "db", 0x1234, 42)
            check("age limit", result["allowed"] == allowed)
            check("age decision", result["path"] == (
                "progress" if step == 1 else "no-progress"))
            check("only a collection takes a second reading",
                  list(times) == ([] if step == 1 else [start + 1]))
    result = refresh_step(fresh_state(), 1, iter([119, 121]), produce(),
                          "db", 0x1234, 42)
    check("unsigned age subtraction wraps",
          result["delta"] == (1 << 64) - 1 and result["path"] == "progress")


def test_skip_counter_width_and_reset():
    # 0x5eee574 adds to one dword. A skipped collection leaves
    # both adjacent values intact, even when that dword wraps.
    for initial, expected in ((0xFFFFFFFF, 0), (1 << 32, 1), (-2, 0xFFFFFFFF)):
        snap = fill_snapshot(5, 100, "db", 0x1234, 42, 11, 22)
        snap["no_progress"] = initial
        state = fresh_state(snapshot=snap)
        state["no_progress"] = initial
        refresh_step(state, 1, iter([150]), None, "db", 0x1234, 42)
        check("dword bump and publication", state["no_progress"] == expected
              and snap["no_progress"] == expected
              and state["published"]["no_progress"] == expected)
        check("dword neighbours", snap["seq"] == 6 and snap["head"] == 100)

    # A new collection clears +0x124 even for a noncanonical
    # spelling. In particular -5 does not survive as 0xfffffffb.
    state = fresh_state()
    state["no_progress"] = -5
    refresh_step(state, 1, iter([10_000_121, 10_000_125]), produce(),
                 "db", 0x1234, 42)
    check("fill clears skipped copies", state["no_progress"] == 0
          and state["snapshot"]["no_progress"] == 0
          and state["published"]["no_progress"] == 0)

    snap = fill_snapshot(0xFFFFFFFE, 100, "db", 0x1234, 42, 11, 22)
    state = fresh_state(snapshot=snap)
    copies = []
    for times in ([150], [10_000_121, 10_000_125], [10_000_130]):
        refresh_step(state, 1, iter(times), produce(), "db", 0x1234, 42)
        copies.append(state["published"])
        check("state agrees with both copies", state["no_progress"]
              == state["snapshot"]["no_progress"] == copies[-1]["no_progress"])
    check("skip, collect, skip", [c["no_progress"] for c in copies] == [1, 0, 1])
    check("collection count wraps independently",
          [c["seq"] for c in copies] == [0xFFFFFFFF, 0, 0])
    check("publication retains the correct clock samples",
          [c["head"] for c in copies] == [100, 10_000_121, 10_000_121])


def test_counter_validation_precedes_writeback():
    for bad in (True, 1.5, "1"):
        for times in ([150], [10_000_121, 10_000_125]):
            state = fresh_state()
            state["no_progress"] = bad
            before = state.copy()
            try:
                refresh_step(state, 1, iter(times), produce(), "db", 0x1234, 42)
            except ValueError:
                check("bad counter leaves state intact", state == before)
            else:
                check("non-integer counter rejected", False)


def test_caller_flag():
    check("caller flag 1 selects background", caller_flag(1) == 0)
    check("caller flag 0 selects foreground", caller_flag(0) == 1)
    check("identity constants",
          CONST_MINUS1 == 0x5D3EF70 and CONST_ZERO == 0x5D3EF80)


def test_native_width_exactness():
    for make in (lambda: budget(True, 10),
                 lambda: budget(0, 10.0),
                 lambda: is_progress(True, 10),
                 lambda: walk_slots([1.0], 1),
                 lambda: format_name("db", True, 42),
                 lambda: caller_flag(True),
                 lambda: fill_snapshot(True, 0, "db", 0x1234, 42, 1, 2)):
        try:
            make()
        except ValueError:
            check("exactness refusal", True)
        else:
            check("exactness refusal", False)
    check("wide flag byte wraps", budget(0x100, None)[0] == 500)
    check("seq wraps at dword",
          fill_snapshot(0xFFFFFFFF, 0, "db", 0x1234, 42, 1, 2)["seq"]
          == 0)
    check("walk returns exact qword, not wide spelling",
          walk_slots([1 << 64], 0) == (0, 0))
    check("walk differing slot returns exact qword",
          walk_slots([(1 << 64) | 5], 0) == (0, 5))
    state = fresh_state(lo=(1 << 64) + 100, hi=120)
    before = dict(state)
    try:
        refresh_step(state, True, iter([150]), produce(),
                     "db", 0x1234, 42)
    except ValueError:
        check("bool flag leaves state untouched", state == before)
    else:
        check("bool flag leaves state untouched", False)
    check("supplied produce80 -1 wraps to qword identity",
          fill_snapshot(0, 0, "db", 0x1234, 42, 1, 2,
                        produce80=-1)["produce80"] == (1 << 64) - 1)


def test_state_fields_read_from_exact_stored_keys():
    # A str-subclass key hash-equals the documented field name,
    # so subscripting spelled state/produce fields from fields
    # nobody stored under those names, and exact-key writes
    # would have left both spellings behind. A truthy "false"
    # subobject flag likewise ran the refresh for a null
    # subobject.
    class SubStr(str):
        pass

    class LyingDict(dict):
        pass

    def respell(record, name):
        record[SubStr(name)] = record.pop(name)
        return record

    def refused(state, values, prod=None):
        try:
            refresh_step(state, 0, iter(values),
                         produce() if prod is None else prod,
                         "db", 0x1234, 42)
        except (ValueError, KeyError):
            return True
        return False

    state = fresh_state()
    state["subobject_present"] = "false"
    check("truthy subobject flag refused",
          refused(state, [180_000_150, 180_000_160]))
    check("dict-subclass state refused",
          refused(LyingDict(fresh_state()), [180_000_150, 180_000_160]))
    for name in ("subobject_present", "counter_lo", "snapshot",
                 "no_progress", "published", "head",
                 "last_value"):
        state = respell(fresh_state(), name)
        check("str-subclass state %s refused" % name,
              refused(state, [180_000_150, 180_000_160]))
        check("refused %s leaves no exact-key write" % name,
              name not in [k for k in state if type(k) is str])
    for name in ("produce70", "produce88"):
        check("str-subclass %s refused" % name,
              refused(fresh_state(), [180_000_150, 180_000_160],
                      respell(produce(), name)))
    check("dict-subclass produce refused",
          refused(fresh_state(), [180_000_150, 180_000_160], LyingDict(produce())))
    # Unread arms stay unread: a null subobject reads only the
    # flag, and the no-progress arm never loads head/produce.
    state = respell(fresh_state(), "counter_lo")
    state["subobject_present"] = False
    check("noop reads only the flag",
          refresh_step(state, 0, iter([]), None,
                       "db", 0x1234, 42)["path"] == "noop")
    state = respell(fresh_state(), "head")
    result = refresh_step(state, 1, iter([200000]), None,
                          "db", 0x1234, 42)
    check("no-progress arm leaves head/produce unread",
          result["path"] == "no-progress"
          and state["no_progress"] == 1)
    # Exact companion shapes refuse subclass spellings too.
    for make in (lambda: walk_slots({0x1111: None}, 0x1111),
                 lambda: format_name(SubStr("db"), 0x1234, 42),
                 lambda: move_string(SubStr("db")),
                 lambda: publish_copy(LyingDict({"seq": 1})),
                 lambda: publish_copy({SubStr("seq"): 1})):
        try:
            make()
        except ValueError:
            check("exact companion shape refusal", True)
        else:
            check("exact companion shape refusal", False)


def main():
    for name, fn in sorted(dict(globals()).items()):
        if name.startswith("test_"):
            fn()
    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
