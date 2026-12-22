"""Tests for tools/shared_handle_copy_115.py, the model of node #115
routine 0x5d50400. The oracle is the routine's own selection and
count rules: selector null or flag 0 copies slot A, flag non-zero
copies slot B, a non-null copied control count rises by exactly 1
modulo 2**32, and the destination's previous pair is never released
by the copy.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from shared_handle_copy_115 import (  # noqa: E402
    ControlBlock, Holder, Selector, copy_active_handle)

CHECKS = [0]


def check(condition, label):
    CHECKS[0] += 1
    if not condition:
        raise AssertionError(label)


def expect_raises(kind, fn, label):
    CHECKS[0] += 1
    try:
        fn()
    except kind:
        return
    except Exception as exc:  # noqa: BLE001 - any other error is a failure
        raise AssertionError("%s: wrong exception %r" % (label, exc))
    raise AssertionError("%s: no exception" % label)


def main():
    # Selector null -> slot A, lock form for the supplied zero global byte.
    ctrl_a, ctrl_b = ControlBlock(3), ControlBlock(7)
    holder = Holder(("ptr-a", ctrl_a), None, ("ptr-b", ctrl_b))
    ptr, ctrl, form = copy_active_handle(holder, global_byte=0)
    check(ptr == "ptr-a" and ctrl is ctrl_a, "null selector copies slot A")
    check(form == "lock", "global byte 0 selects the lock form")
    check(ctrl_a.count == 4, "slot A count rises by exactly 1")
    check(ctrl_b.count == 7, "slot B count untouched when A is copied")

    # Selector flag 0 -> slot A.
    ctrl_a, ctrl_b = ControlBlock(0), ControlBlock(0)
    holder = Holder(("ptr-a", ctrl_a), Selector(0), ("ptr-b", ctrl_b))
    ptr, ctrl, form = copy_active_handle(holder)
    check(ptr == "ptr-a" and ctrl is ctrl_a, "flag 0 copies slot A")
    check(ctrl_a.count == 1 and ctrl_b.count == 0, "flag 0 counts only A")

    # Selector flag non-zero (1 and 255) -> slot B.
    for flag in (1, 255):
        ctrl_a, ctrl_b = ControlBlock(5), ControlBlock(9)
        holder = Holder(("ptr-a", ctrl_a), Selector(flag), ("ptr-b", ctrl_b))
        ptr, ctrl, form = copy_active_handle(holder)
        check(ptr == "ptr-b" and ctrl is ctrl_b,
              "flag %d copies slot B" % flag)
        check(ctrl_b.count == 10 and ctrl_a.count == 5,
              "flag %d counts only B" % flag)

    # Global byte non-zero -> plain form, count still rises by 1.
    ctrl_a = ControlBlock(2)
    holder = Holder(("ptr-a", ctrl_a), None, ("ptr-b", None))
    ptr, ctrl, form = copy_active_handle(holder, global_byte=1)
    check(form == "plain", "global byte non-zero selects the plain form")
    check(ctrl_a.count == 3, "plain form still increments by 1")

    # Copied control null -> pair copied, nothing incremented, no form.
    holder = Holder(("ptr-a", None), Selector(9), ("ptr-b", None))
    ptr, ctrl, form = copy_active_handle(holder)
    check(ptr == "ptr-b" and ctrl is None and form is None,
          "null control copies the pair with no increment")

    # The routine tests only the control pointer: a null managed
    # pointer with a live control still increments that control.
    ctrl_b = ControlBlock(4)
    holder = Holder(("ptr-a", None), Selector(1), (None, ctrl_b))
    ptr, ctrl, form = copy_active_handle(holder)
    check(ptr is None and ctrl_b.count == 5,
          "null pointer with live control still increments")

    # Each copy bumps again: the destination's previous pair is not
    # released by the copy, it is simply overwritten by the caller.
    ctrl_a = ControlBlock(0)
    holder = Holder(("ptr-a", ctrl_a), None, ("ptr-b", None))
    copy_active_handle(holder)
    copy_active_handle(holder)
    check(ctrl_a.count == 2, "two copies increment twice, no release")

    # The count is a 32-bit dword: the increment wraps at the top of
    # the range instead of growing past it.
    ctrl_a = ControlBlock(0xFFFFFFFF)
    holder = Holder(("ptr-a", ctrl_a), None, ("ptr-b", None))
    copy_active_handle(holder)
    check(ctrl_a.count == 0, "count 0xFFFFFFFF wraps to 0")
    ctrl_a = ControlBlock(0xFFFFFFFE)
    holder = Holder(("ptr-a", ctrl_a), None, ("ptr-b", None))
    copy_active_handle(holder)
    check(ctrl_a.count == 0xFFFFFFFF,
          "count 0xFFFFFFFE rises to 0xFFFFFFFF")

    # Native-width reads: selector/global bytes keep only their low
    # byte and the count is a dword; non-integers still raise.
    check(Selector(256).flag == 0, "selector 256 reads as byte 0")
    check(Selector(-1).flag == 255, "selector -1 reads as byte 255")
    ctrl_a = ControlBlock(2)
    holder = Holder(("ptr-a", ctrl_a), None, ("ptr-b", None))
    check(copy_active_handle(holder, global_byte=256)[2] == "lock",
          "global byte 256 reads as byte 0 (lock form)")
    expect_raises(TypeError,
                  lambda: copy_active_handle(holder, global_byte="x"),
                  "non-integer global byte")
    check(ControlBlock(0x100000000).count == 0,
          "count 2**32 reads as dword 0")
    check(ControlBlock(-1).count == 0xFFFFFFFF,
          "count -1 reads as all-ones dword")
    expect_raises(TypeError, lambda: ControlBlock(True), "boolean count")

    # Both arms reload the copied control and skip the GOT load for null.
    sel = Selector(1)
    holder = Holder(("a", None), sel, ("b", None))
    sel.flag = 256
    check(copy_active_handle(holder)[0] == "a", "reload selector byte")
    for flag in (0, 1):
        sel.flag = flag
        check(copy_active_handle(holder, object())[2] is None,
              "no global byte read for a null control")
    sel.flag = False
    expect_raises(TypeError, lambda: copy_active_handle(holder), "mutated non-integer selector")

    # A changed count is read as a dword. A malformed count must not
    # trigger an update, and a failed global read precedes the increment.
    ctrl = ControlBlock(0)
    holder = Holder(("a", None), Selector(1), ("b", ctrl))
    ctrl.count = (1 << 64) - 1
    copy_active_handle(holder, 1)
    check(ctrl.count == 0, "current count wraps at dword width")
    ctrl.count = True
    expect_raises(TypeError, lambda: copy_active_handle(holder), "mutated non-integer count")
    check(ctrl.count is True, "invalid count left intact")
    ctrl.count = 17
    expect_raises(TypeError, lambda: copy_active_handle(holder, None), "invalid global byte")
    check(ctrl.count == 17, "invalid global leaves count intact")


    # Exact reads: an int subclass is not a native byte/dword, at
    # construction or mutated in afterwards; the global byte stays
    # unread when the copied control is null.
    class Sub(int):
        pass

    expect_raises(TypeError, lambda: ControlBlock(Sub(1)),
                  "subclass count refused")
    expect_raises(TypeError, lambda: Selector(Sub(1)),
                  "subclass flag refused")
    ctrl = ControlBlock(3)
    holder = Holder(("a", ctrl), None, ("b", None))
    expect_raises(TypeError,
                  lambda: copy_active_handle(holder, Sub(0)),
                  "subclass global byte refused")
    check(ctrl.count == 3, "subclass global leaves count intact")
    ctrl.count = Sub(3)
    expect_raises(TypeError, lambda: copy_active_handle(holder),
                  "mutated subclass count refused")
    check(type(ctrl.count) is Sub, "subclass count left intact")
    sel = Selector(0)
    sel.flag = Sub(1)
    holder = Holder(("a", None), sel, ("b", None))
    expect_raises(TypeError, lambda: copy_active_handle(holder),
                  "mutated subclass flag refused")
    holder = Holder(("a", None), None, ("b", None))
    check(copy_active_handle(holder, Sub(1))[2] is None,
          "subclass global byte unread for a null control")

    # Pointer qwords read 0 (and 2**64 wrapping to it) as null,
    # exactly like None: the selector pointer at holder +0x10
    # selects slot A without a flag read, and a null-qword copied
    # control copies the pair with no increment and no global-byte
    # read, returned as None.
    for null in (0, 1 << 64):
        ctrl_a, ctrl_b = ControlBlock(3), ControlBlock(7)
        holder = Holder(("ptr-a", ctrl_a), null, ("ptr-b", ctrl_b))
        ptr, ctrl, form = copy_active_handle(holder)
        check(ptr == "ptr-a" and ctrl is ctrl_a and form == "lock",
              "null qword selector copies slot A")
        check(ctrl_a.count == 4 and ctrl_b.count == 7,
              "null qword selector counts only A")
        holder = Holder(("ptr-a", null), Selector(0), ("ptr-b", None))
        check(copy_active_handle(holder, object())
              == ("ptr-a", None, None),
              "null qword control in slot A, global byte unread")
        holder = Holder(("ptr-a", None), Selector(1), ("ptr-b", null))
        check(copy_active_handle(holder, object())
              == ("ptr-b", None, None),
              "null qword control in slot B, global byte unread")

    # Exact shapes: a Holder/Selector/ControlBlock subclass
    # spells the slot, flag or count it yields, a list/string
    # slot unpacks into a pair it is not, and a string control
    # crashes raw on the count read. The unselected slot and a
    # null-qword control stay unchecked.
    class LyingHolder(Holder):
        pass

    class LyingSelector(Selector):
        pass

    class LyingControl(ControlBlock):
        pass

    ctrl = ControlBlock(3)
    for bad_holder in (LyingHolder(("a", ctrl), None, ("b", None)),
                       [("a", ctrl), None, ("b", None)], "holder"):
        expect_raises(TypeError,
                      lambda h=bad_holder: copy_active_handle(h),
                      "malformed holder refused")
    for bad_selector in (LyingSelector(1), 1, "selector"):
        holder = Holder(("a", None), bad_selector, ("b", None))
        expect_raises(TypeError, lambda h=holder: copy_active_handle(h),
                      "malformed selector refused")
    for bad_slot in (["a", ctrl], "ab", ("a",), ("a", ctrl, "x")):
        holder = Holder(bad_slot, None, ("b", None))
        expect_raises(TypeError, lambda h=holder: copy_active_handle(h),
                      "malformed slot refused")
    for bad_control in (LyingControl(3), "control", 1):
        holder = Holder(("a", bad_control), None, ("b", None))
        expect_raises(TypeError, lambda h=holder: copy_active_handle(h),
                      "malformed control refused")
    check(ctrl.count == 3, "malformed shapes leave the count intact")
    holder = Holder(("a", None), None, "unselected")
    check(copy_active_handle(holder) == ("a", None, None),
          "unselected slot stays unread")

    # The copied pointer is the pair's first qword: bool,
    # float and subclass spellings compare equal to a pointer
    # value they are not, so they refuse before the count
    # moves; exact int/str and opaque tokens pass through,
    # and a malformed pointer in the unselected slot is
    # never read.
    class SubInt(int):
        pass

    class SubStr(str):
        pass

    for bad_pointer in (True, 1.0, 1 + 0j, SubInt(7), SubStr("p")):
        ctrl = ControlBlock(3)
        holder = Holder((bad_pointer, ctrl), None, ("b", None))
        expect_raises(TypeError,
                      lambda h=holder: copy_active_handle(h),
                      "malformed pointer refused")
        check(ctrl.count == 3,
              "malformed pointer leaves the count intact")
    ctrl = ControlBlock(3)
    holder = Holder((7, ctrl), None, (True, None))
    check(copy_active_handle(holder) == (7, ctrl, "lock"),
          "exact int pointer passes, unselected slot unread")
    check(ctrl.count == 4, "exact int pointer still increments")

    # Deleted modelled fields refuse with TypeError, not a raw
    # AttributeError; the unselected slot stays unread.
    holder = Holder((7, None), None, ("b", None))
    del holder.selector
    expect_raises(TypeError, lambda: copy_active_handle(holder),
                  "deleted selector refused")
    holder = Holder((7, None), Selector(0), ("b", None))
    del holder.selector.flag
    expect_raises(TypeError, lambda: copy_active_handle(holder),
                  "deleted selector flag refused")
    holder = Holder((7, None), None, ("b", None))
    del holder.slot_a
    expect_raises(TypeError, lambda: copy_active_handle(holder),
                  "deleted selected slot_a refused")
    holder = Holder((7, None), Selector(1), ("b", None))
    del holder.slot_b
    expect_raises(TypeError, lambda: copy_active_handle(holder),
                  "deleted selected slot_b refused")
    holder = Holder((7, None), None, ("b", None))
    del holder.slot_b
    check(copy_active_handle(holder) == (7, None, None),
          "deleted unselected slot stays unread")
    ctrl = ControlBlock(3)
    holder = Holder((7, ctrl), None, ("b", None))
    del ctrl.count
    expect_raises(TypeError, lambda: copy_active_handle(holder),
                  "deleted control count refused")
    ctrl = ControlBlock(3)
    holder = Holder((7, ctrl), None, ("b", None))
    check(copy_active_handle(holder) == (7, ctrl, "lock")
          and ctrl.count == 4, "intact holder still copies")


    # A str-subclass key hash-equal to a field name is not the
    # stored field: respelled selector/flag/selected slot/count
    # refuse, and the unselected slot stays unread.
    class Resp(str):
        pass

    def respell(obj, name):
        obj.__dict__[Resp(name)] = obj.__dict__.pop(name)
        return obj

    ctrl = ControlBlock(3)
    holder = respell(Holder((7, ctrl), None, ("b", None)), "selector")
    expect_raises(TypeError, lambda: copy_active_handle(holder),
                  "respelled selector refused")
    check(ctrl.count == 3, "respelled selector leaves count unmoved")
    ctrl = ControlBlock(3)
    holder = Holder((7, ctrl), respell(Selector(0), "flag"),
                    ("b", None))
    expect_raises(TypeError, lambda: copy_active_handle(holder),
                  "respelled flag refused")
    check(ctrl.count == 3, "respelled flag leaves count unmoved")
    ctrl = ControlBlock(3)
    holder = respell(Holder((7, ctrl), None, ("b", None)), "slot_a")
    expect_raises(TypeError, lambda: copy_active_handle(holder),
                  "respelled selected slot_a refused")
    check(ctrl.count == 3, "respelled slot_a leaves count unmoved")
    holder = respell(Holder((7, None), Selector(1), ("b", None)),
                     "slot_b")
    expect_raises(TypeError, lambda: copy_active_handle(holder),
                  "respelled selected slot_b refused")
    ctrl = respell(ControlBlock(3), "count")
    holder = Holder((7, ctrl), None, ("b", None))
    expect_raises(TypeError, lambda: copy_active_handle(holder),
                  "respelled control count refused")
    check(ctrl.count == 3, "respelled count stays unmoved")
    ctrl = ControlBlock(3)
    holder = respell(Holder((7, ctrl), None, ("b", None)), "slot_b")
    check(copy_active_handle(holder) == (7, ctrl, "lock")
          and ctrl.count == 4,
          "respelled unselected slot stays unread")

    # The copied pointer is a qword read at native width, like
    # the selector/control pointers: wide/negative exact-int
    # spellings wrap to their low 64 bits, while str/opaque
    # tokens and None pass through unchanged.
    for wide, wrapped in ((1 << 64, 0), ((1 << 64) + 7, 7),
                          (-1, (1 << 64) - 1)):
        ctrl = ControlBlock(3)
        holder = Holder((wide, ctrl), None, ("b", None))
        check(copy_active_handle(holder) == (wrapped, ctrl, "lock"),
              "wide pointer %r wraps to qword %r" % (wide, wrapped))
        check(ctrl.count == 4,
              "wide pointer still increments the control")
    holder = Holder((None, None), None, ("b", None))
    check(copy_active_handle(holder) == (None, None, None),
          "None pointer passes through unchanged")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
