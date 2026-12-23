"""Tests for the node #115 slot replace model (0x5d4cc80).

Target-grounded expectations: the null-slot report path
with its exact stack block, the flag-selected node shape
and insert callee, the slot store before the old release,
the release-then-notify order, the returned output
pointer, and the input guards. Run from the repository
root:

    python3 tests/test_slot_replace_4cc80_115.py
"""

import sys
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from slot_replace_4cc80_115 import (
    FIELD_ADDR, FLAG_OFFSET, INSERT_CALLEE_FLAG_NONZERO,
    INSERT_CALLEE_FLAG_ZERO, NODE_SIZE, OPERATOR_NEW,
    REPORT_BLOCK, REPORT_CALLEE, REPORT_MESSAGE, REPORT_REGS,
    VTABLE_FLAG_NONZERO, VTABLE_FLAG_ZERO, Key, Node,
    RecordingHooks, slot_replace)

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def test_constants():
    check("node size", NODE_SIZE == 0x70)
    check("flag offset", FLAG_OFFSET == 0x4C9)
    check("flag-zero vtable", VTABLE_FLAG_ZERO == 0x64D2C38)
    check("flag-nonzero vtable", VTABLE_FLAG_NONZERO == 0x64D2CA0)
    check("flag-zero insert callee", INSERT_CALLEE_FLAG_ZERO == 0x606C680)
    check("flag-nonzero insert callee",
          INSERT_CALLEE_FLAG_NONZERO == 0x606EF50)
    check("report callee", REPORT_CALLEE == 0x61CF670)
    check("operator new", OPERATOR_NEW == 0x63F0DD0)
    check("report block", REPORT_BLOCK == (0x960EE0, 0x20, 0x4376FD, 0))
    check("report message", REPORT_MESSAGE == b"stats_iterator not preallocated.")
    check("slice lengths", REPORT_BLOCK[1::2] == (len(REPORT_MESSAGE), 0))
    check("report regs", REPORT_REGS == {"esi": 4, "edx": 0, "r9": 0})


def test_null_slot_reports_and_returns_owner():
    hooks = RecordingHooks()
    owner = object()
    result = slot_replace(owner, Key(0), "a", "b", None, hooks)
    check("null slot returns the owner", result is owner)
    check("null slot only reports, nothing else",
          hooks.events == [("report", REPORT_BLOCK, REPORT_REGS)])


def common_fields(node, key, a, b):
    check("vtable slot", node.fields[0x00] in
          (VTABLE_FLAG_ZERO, VTABLE_FLAG_NONZERO))
    check("+0x10 carries rdx", node.fields[0x10] == a)
    check("+0x18 carries rcx", node.fields[0x18] == b)
    check("+0x28 zeroed", node.fields[0x28] == 0)
    check("+0x30 zeroed", node.fields[0x30] == 0)
    check("+0x38 points at +0x28",
          node.fields[0x38] == (FIELD_ADDR, 0x28))
    check("+0x40 points at +0x28",
          node.fields[0x40] == (FIELD_ADDR, 0x28))
    check("+0x48 zeroed", node.fields[0x48] == 0)
    check("+0x50 zeroed", node.fields[0x50] == 0)
    check("+0x54 word zeroed", node.fields[0x54] == 0)
    check("+0x58 zeroed", node.fields[0x58] == 0)
    check("+0x60 set to 1", node.fields[0x60] == 1)
    check("+0x68 carries the key", node.fields[0x68] is key)
    check("+0x20 never written", 0x20 not in node.fields)


def test_flag_zero_path_empty_slot():
    hooks = RecordingHooks()
    owner = object()
    key = Key(0)
    slot = [None]
    result = slot_replace(owner, key, "a", "b", slot, hooks)
    node = slot[0]
    check("flag-zero path returns the owner", result is owner)
    check("flag-zero vtable used", node.fields[0x00] == VTABLE_FLAG_ZERO)
    check("flag-zero path leaves +0x08 untouched",
          0x08 not in node.fields)
    common_fields(node, key, "a", "b")
    kinds = [e[0] for e in hooks.events]
    check("flag-zero event order",
          kinds == ["alloc", "insert_a", "notify"])
    check("alloc size is 0x70", hooks.events[0] == ("alloc", 0x70))
    check("insert_a takes node, rdx, rcx",
          hooks.events[1] == ("insert_a", node, "a", "b"))
    check("notify takes owner and node",
          hooks.events[2] == ("notify", owner, node))


def test_flag_nonzero_path_with_old_node():
    hooks = RecordingHooks()
    owner = object()
    key = Key(7)
    old = Node()
    slot = [old]
    result = slot_replace(owner, key, "a", "b", slot, hooks)
    node = slot[0]
    check("flag-nonzero path returns the owner", result is owner)
    check("flag-nonzero vtable used",
          node.fields[0x00] == VTABLE_FLAG_NONZERO)
    check("flag-nonzero path zeroes +0x08", node.fields[0x08] == 0)
    common_fields(node, key, "a", "b")
    kinds = [e[0] for e in hooks.events]
    check("flag-nonzero event order with old node",
          kinds == ["alloc", "insert_b", "release", "notify"])
    check("insert_b takes node, rdx, rcx",
          hooks.events[1] == ("insert_b", node, "a", "b"))
    check("old node released", hooks.events[2] == ("release", old))
    check("notify after release",
          hooks.events[3] == ("notify", owner, node))
    check("slot holds the new node", slot[0] is node)


def test_flag_is_zero_vs_nonzero_only():
    for flag in (1, 0x40, 0xFF):
        hooks = RecordingHooks()
        slot = [None]
        slot_replace(object(), Key(flag), "a", "b", slot, hooks)
        kinds = [e[0] for e in hooks.events]
        check("any nonzero flag takes the nonzero path",
              kinds == ["alloc", "insert_b", "notify"])
        check("any nonzero flag zeroes +0x08",
              slot[0].fields[0x08] == 0)


def test_flag_read_as_one_byte():
    # The flag is the byte at +0x4c9: only its low byte is read,
    # so 0x100 is a zero flag and 0x1ff a nonzero one.
    for flag, kinds, vtable in (
            (0x100, ["alloc", "insert_a", "notify"], VTABLE_FLAG_ZERO),
            (0x1FF, ["alloc", "insert_b", "notify"],
             VTABLE_FLAG_NONZERO)):
        hooks = RecordingHooks()
        slot = [None]
        slot_replace(object(), Key(flag), "a", "b", slot, hooks)
        check("flag read as one byte: path for %#x" % flag,
              [e[0] for e in hooks.events] == kinds)
        check("flag read as one byte: vtable for %#x" % flag,
              slot[0].fields[0x00] == vtable)
    hooks = RecordingHooks()
    slot = [None]
    slot_replace(object(), Key(0x100), "a", "b", slot, hooks)
    check("0x100 flag leaves +0x08 untouched",
          0x08 not in slot[0].fields)


def test_guards():
    hooks = RecordingHooks()
    try:
        slot_replace(object(), None, "a", "b", [None], hooks)
        check("null key raises", False)
    except ValueError:
        check("null key raises", True)
    check("null key raises before any event", hooks.events == [])
    hooks = RecordingHooks()
    owner = object()
    result = slot_replace(owner, Key(0), "a", "b", [None], hooks)
    check("owner is never dereferenced, only returned and notified",
          result is owner)


def test_native_width_exactness():
    # a/b are qword stores: wide spellings wrap in the node
    # fields and in the insert call arguments.
    hooks = RecordingHooks()
    slot = [0]  # qword-zero old node: no release
    slot_replace("owner", Key(1), (1 << 64) + 5, (1 << 64) + 6,
                 slot, hooks)
    node = slot[0]
    check("a/b stored as qwords",
          node.fields[0x10] == 5 and node.fields[0x18] == 6)
    check("insert args masked",
          ("insert_b", node, 5, 6) in hooks.events)
    check("zero old node not released",
          not any(e[0] == "release" for e in hooks.events))
    # Bool flag/a refuse before any allocation.
    for key, a in ((Key(True), 1), (Key(1), True)):
        hooks = RecordingHooks()
        try:
            slot_replace("owner", key, a, 2, [None], hooks)
            check("bool operand refused", False)
        except ValueError:
            check("bool operand refused", hooks.events == [])
    # Malformed slot shapes refuse before allocating.
    for bad_slot in (5, []):
        hooks = RecordingHooks()
        try:
            slot_replace("owner", Key(1), 1, 2, bad_slot, hooks)
            check("malformed slot refused", False)
        except ValueError:
            check("malformed slot refused", hooks.events == [])
    # A qword-zero slot pointer takes the report path.
    hooks = RecordingHooks()
    check("zero slot reports",
          slot_replace("owner", Key(1), 1, 2, 0, hooks) == "owner"
          and hooks.events[0][0] == "report")


def test_exact_shapes_1945():
    # The pinned report registers are handed to the report hook; a
    # hook (or any caller) mutating them must not rewrite the
    # InvalidArgument registers for the next null-slot report.
    try:
        REPORT_REGS["esi"] = 9
        check("report regs read-only", False)
    except TypeError:
        check("report regs read-only", REPORT_REGS["esi"] == 4)
    class SubInt(int):
        pass
    class SubList(list):
        pass
    for a, slot in ((SubInt(1), [None]), (1, [SubInt(0)]),
                    (1, SubList([None]))):
        hooks = RecordingHooks()
        try:
            slot_replace("owner", Key(1), a, 2, slot, hooks)
            check("subclass operand refused", False)
        except ValueError:
            check("subclass operand refused", hooks.events == [])


def test_exact_key_shape_0815():
    # A duck-typed/subclass key must not spell the +0x4c9 flag
    # byte that selects the node shape and insert callee; the
    # refusal leaves the slot and hooks untouched. The
    # null-slot report never reads the key, so a duck key
    # there still reports.
    class DuckKey:
        flag_byte = 0
    class SubKey(Key):
        pass
    for bad_key in (DuckKey(), SubKey(0)):
        hooks = RecordingHooks()
        slot = [None]
        try:
            slot_replace("owner", bad_key, "a", "b", slot, hooks)
            check("duck/subclass key refused", False)
        except ValueError:
            check("duck/subclass key refused",
                  hooks.events == [] and slot == [None])
    hooks = RecordingHooks()
    check("null slot key unread",
          slot_replace("owner", DuckKey(), "a", "b", None, hooks)
          == "owner" and len(hooks.events) == 1)


def test_deleted_flag_byte_refuses():
    # A flag byte deleted after construction refuses with
    # ValueError before allocating, not a raw AttributeError; the
    # null-slot report path never reads the key, as before.
    key = Key(1)
    del key.flag_byte
    hooks = RecordingHooks()
    try:
        slot_replace("owner", key, 1, 2, [None], hooks)
        raise AssertionError("deleted flag_byte did not raise")
    except ValueError:
        pass
    check("deleted flag_byte allocates nothing", hooks.events == [])
    hooks = RecordingHooks()
    check("null slot still reports without reading key",
          slot_replace("owner", key, 1, 2, None, hooks) == "owner"
          and len(hooks.events) == 1)
    hooks = RecordingHooks()
    slot = [None]
    check("intact key still replaces",
          slot_replace("owner", Key(0), 1, 2, slot, hooks) == "owner"
          and slot[0] is not None)


def test_flag_byte_exact_spelling():
    # The +0x4c9 flag byte must be spelled by an exact str key in
    # an exact instance dict. A str-subclass key, or a dict
    # subclass installed as __dict__ lying through
    # __contains__/__getitem__, must not select the flag-nonzero
    # node shape/insert callee; refusal allocates nothing. The
    # null-slot report never reads the key, as before.
    class SubStr(str):
        pass
    class LyingDict(dict):
        def __contains__(self, key):
            return True
        def __getitem__(self, key):
            return 1
    subclass_key = Key(0)
    del subclass_key.__dict__["flag_byte"]
    subclass_key.__dict__[SubStr("flag_byte")] = 1
    lying_key = Key(0)
    lying_key.__dict__ = LyingDict()
    for bad_key in (subclass_key, lying_key):
        hooks = RecordingHooks()
        slot = [None]
        try:
            slot_replace("owner", bad_key, 1, 2, slot, hooks)
            check("inexact flag_byte spelling refused", False)
        except ValueError:
            check("inexact flag_byte spelling refused",
                  hooks.events == [] and slot == [None])
        hooks = RecordingHooks()
        check("null slot key unread",
              slot_replace("owner", bad_key, 1, 2, None, hooks)
              == "owner" and len(hooks.events) == 1)
    hooks = RecordingHooks()
    slot = [None]
    check("intact key still replaces",
          slot_replace("owner", Key(1), 1, 2, slot, hooks) == "owner"
          and slot[0] is not None
          and hooks.events[1][0] == "insert_b")


def test_inexact_numeric_spellings_refuse():
    # Pointer/qword slots: float/complex/Decimal/Fraction
    # spellings of 0/1 hash/compare as qword 0/1, so they must
    # refuse instead of being released as a live old node or
    # stored verbatim at +0x10/+0x18. Nothing allocates.
    for spelling in (0.0, 1.0, 0j, Decimal(0), Decimal(1),
                     Fraction(0), Fraction(1)):
        for slot, a, b in (([spelling], "a", "b"),
                           ([None], spelling, "b"),
                           ([None], "a", spelling)):
            hooks = RecordingHooks()
            try:
                slot_replace(object(), Key(1), a, b, slot, hooks)
            except ValueError:
                pass
            else:
                raise AssertionError(
                    "expected ValueError for %r" % (spelling,))
            check("inexact spelling leaves no events",
                  hooks.events == [])
            check("inexact spelling leaves slot untouched",
                  slot[0] is spelling or slot[0] is None)


def main():
    test_constants()
    test_null_slot_reports_and_returns_owner()
    test_flag_zero_path_empty_slot()
    test_flag_nonzero_path_with_old_node()
    test_flag_is_zero_vs_nonzero_only()
    test_flag_read_as_one_byte()
    test_guards()
    test_native_width_exactness()
    test_exact_shapes_1945()
    test_exact_key_shape_0815()
    test_deleted_flag_byte_refuses()
    test_flag_byte_exact_spelling()
    test_inexact_numeric_spellings_refuse()
    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
