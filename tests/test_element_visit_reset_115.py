"""Tests for tools/element_visit_reset_115.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from element_visit_reset_115 import (  # noqa: E402
    element_visit_reset, site1_call_arg, site2_call_arg)

CHECKS = []


def check(name, condition):
    CHECKS.append(name)
    assert condition, name


def main():
    # Empty range: no visit, field 0 zeroed, end untouched (= begin).
    seen = []
    obj = {0x00: 7, 0x08: 0x1000, 0x10: 0x1000}
    assert element_visit_reset(obj, seen.append) == []
    check("empty no visits", seen == [])
    check("empty zeroes field 0", obj[0x00] == 0)
    check("empty end unchanged", obj[0x10] == 0x1000)
    check("begin untouched", obj[0x08] == 0x1000)

    # Single element, return discarded.
    seen = []
    obj = {0x00: 3, 0x08: 0x2000, 0x10: 0x2180}
    visited = element_visit_reset(obj, lambda p: seen.append(p) or 99)
    check("single visit", visited == [0x2000] and seen == [0x2000])
    check("single resets end", obj[0x10] == 0x2000 and obj[0x00] == 0)

    # Three elements in increasing order, stride 0x180.
    seen = []
    obj = {0x00: 1, 0x08: 0x3000, 0x10: 0x3480}
    visited = element_visit_reset(obj, seen.append)
    check("three in order", visited == [0x3000, 0x3180, 0x3300])
    check("three resets", obj[0x10] == 0x3000 and obj[0x08] == 0x3000)

    # Field 0 is zeroed even before the first visit is observed.
    order = []
    def visit(p):
        order.append(("visit", obj[0x00]))
    obj = {0x00: 5, 0x08: 0x4000, 0x10: 0x4180}
    element_visit_reset(obj, visit)
    check("field 0 zero before visit", order == [("visit", 0)])

    # Guards.
    for missing in (0x00, 0x08, 0x10):
        obj = {0x00: 0, 0x08: 0x1000, 0x10: 0x1000}
        del obj[missing]
        try:
            element_visit_reset(obj, lambda p: None)
            raise AssertionError("missing field not raised")
        except ValueError:
            pass
    check("missing-field guards", True)
    for begin, end in ((0x1000, 0x1080), (0x2000, 0x1000), (0x1000, 0x1001)):
        obj = {0x00: 0, 0x08: begin, 0x10: end}
        try:
            element_visit_reset(obj, lambda p: None)
            raise AssertionError("bad range not raised")
        except ValueError:
            pass
    check("unaligned/inverted raises", True)
    # A rejected range must not leave field 0 already zeroed.
    obj = {0x00: 7, 0x08: 0x1000, 0x10: 0x1080}
    try:
        element_visit_reset(obj, lambda p: None)
        raise AssertionError("bad range not raised")
    except ValueError:
        pass
    check("bad range leaves field 0 untouched", obj[0x00] == 7)

    # Site helpers.
    check("site1 zero pointer", site1_call_arg(0) is None)
    check("site1 shifts by 0x18", site1_call_arg(0x5000) == 0x5018)
    check("site2 passes object", site2_call_arg(0x6000) == 0x6000)

    # Site 1 tests the qword before doing either pointer addition.
    stores = []
    def store_byte(address, value):
        stores.append((address, value))

    limit = 1 << 64
    for pointer in (limit, -limit):
        check("wrapped null skips site1", site1_call_arg(pointer, store_byte=store_byte) is None)
    check("null leaves byte untouched", not stores)
    check("wrapped argument is still a call",
          site1_call_arg(-0x18, store_byte=store_byte) == 0)
    check("site1 writes at the unshifted address", stores == [(0x309, 0)])
    check("high bits discarded before site1",
          site1_call_arg(limit + 8, store_byte=store_byte) == 0x20)
    check("site1 byte address", stores[-1] == (0x329, 0))

    # The loop-exit edge skips the flag. A skipped empty-arm call
    # cannot reach the stack-object load, even for an unreadable slot.
    check("site2 qword", site2_call_arg(-1) == limit - 1)
    check("site2 passes zero", site2_call_arg(limit) == 0)
    check("site2 empty arm reads one byte",
          site2_call_arg(limit + 3, empty_arm_byte=0x100) == 3)
    check("site2 empty arm skips qword",
          site2_call_arg(object(), empty_arm_byte=0x101) is None)

    # Exact integers: bool/float/str must not alias qwords/byte.
    for begin, end in ((True, True), (0x1000, float(0x1180)), ("4096", 0x1180)):
        obj = {0x00: 7, 0x08: begin, 0x10: end}
        try:
            element_visit_reset(obj, lambda p: None)
            raise AssertionError("non-integer range not raised")
        except ValueError:
            pass
        check("non-integer range leaves field 0", obj[0x00] == 7)
    for bad in (True, 8.0, "8"):
        for call in (lambda: site1_call_arg(bad),
                     lambda: site2_call_arg(bad),
                     lambda: site2_call_arg(0x6000, empty_arm_byte=bad)):
            try:
                call()
                raise AssertionError("non-integer operand not raised")
            except ValueError:
                pass
    check("non-integer site operands raise", True)
    # Wrapping preserved; skipped empty arm still leaves stack unread.
    check("wrapped range preserved",
          element_visit_reset({0x00: 1, 0x08: limit + 0x1000, 0x10: limit + 0x1000}, lambda p: None) == [])
    check("skipped arm leaves stack unread", site2_call_arg(object(), empty_arm_byte=1) is None)

    # Non-callable visit refuses before field 0 is zeroed.
    obj = {0x00: 7, 0x08: 0x1000, 0x10: 0x1180}
    try:
        element_visit_reset(obj, None)
        raise AssertionError("non-callable visit not raised")
    except ValueError:
        pass
    check("non-callable visit leaves object untouched",
          obj == {0x00: 7, 0x08: 0x1000, 0x10: 0x1180})
    check("empty range leaves visit unread",
          element_visit_reset({0x00: 7, 0x08: 0x1000, 0x10: 0x1000},
                              None) == [])

    # Exact dict: a subclass lying through
    # __contains__/__getitem__/__setitem__ must not spell the
    # range or swallow the reset stores, and store_byte must be
    # callable on the arm that calls it (unread on the null arm).
    class LyingDict(dict):
        def __contains__(self, key):
            return True

        def __getitem__(self, key):
            return 0x1000

        def __setitem__(self, key, value):
            pass

    try:
        element_visit_reset(LyingDict(), lambda p: None)
        check("lying obj refused", False)
    except ValueError:
        check("lying obj refused", True)
    try:
        site1_call_arg(0x6000, store_byte=5)
        check("non-callable store_byte refused", False)
    except ValueError:
        check("non-callable store_byte refused", True)
    check("null arm leaves store_byte unread",
          site1_call_arg(0, store_byte=5) is None)

    # Exact offset keys: False/0.0, 8.0 and 16.0 hash-equal the
    # 0x00/0x08/0x10 offsets, and an int-subclass key spells an
    # offset without being it; none may alias a field, and a
    # refusal must leave the object untouched.
    class OffsetKey(int):
        pass

    for aliased in ({False: 7, 8.0: 0x1000, 16.0: 0x1180},
                    {0.0: 7, 0x08: 0x1000, 0x10: 0x1000},
                    {OffsetKey(0): 7, OffsetKey(8): 0x1000,
                     OffsetKey(16): 0x1000}):
        before = dict(aliased)
        try:
            element_visit_reset(aliased, lambda p: None)
            raise AssertionError("aliased offset key not raised")
        except ValueError:
            pass
        check("aliased offset key refused untouched", aliased == before)

    # A visit respelling 0x00/0x10 under hash-equal float keys
    # must refuse: the reset store would otherwise land under
    # 16.0 and the zeroed field 0 would be lost, while success
    # was reported with no exact offset keys left.
    obj = {0x00: 7, 0x08: 0x1000, 0x10: 0x1180}
    def respell(p):
        del obj[0x00]
        obj[0.0] = 9
        del obj[0x10]
        obj[16.0] = 0x1180
    try:
        element_visit_reset(obj, respell)
        raise AssertionError("respelled offset keys not raised")
    except ValueError:
        pass
    check("visit respelling offsets refused", True)

    # Packet checks: semantic records only, no per-instruction list.
    import json
    packet = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-element-visit-reset-115"
    records = json.loads((packet / "records.json").read_text())
    check("records routine", records["routine"]["address"] == "0x5f6eac0")
    check("records sites", [s["site"] for s in records["call_sites"]] == ["0x5f76388", "0x5fa1796"])
    check("records no instruction list", "instructions" not in records and "mnemonics" not in records)
    print("%d checks passed" % len(CHECKS))



def test_pinned_constants_refused_0915():
    # STEP rebound to 0x100 accepted a range that is not a whole number
    # of 0x180 elements and visited inside an element; MASK64 rebound
    # truncated begin/end and both site pointers; either name deleted
    # crashed raw. The names could be rebound or deleted unchecked.
    import element_visit_reset_115 as mod
    names = ('MASK64', 'STEP')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.element_visit_reset({0x00: 7, 0x08: 0x1000, 0x10: 0x1000}, lambda p: None)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.STEP = 0x100
        try:
            refused()
        finally:
            mod.STEP = saved['STEP']
        del mod.MASK64
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.MASK64 == 0xffffffffffffffff
    assert mod.STEP == 0x180
    _obj = {0x00: 7, 0x08: 0x1000, 0x10: 0x1180}
    _seen = []
    assert mod.element_visit_reset(_obj, _seen.append) == [0x1000]
    assert _seen == [0x1000] and _obj[0x10] == 0x1000
    assert mod.site1_call_arg(0x2000) == 0x2018
    assert mod.site2_call_arg(0x3000) == 0x3000

if __name__ == "__main__":
    test_pinned_constants_refused_0915()
    main()
