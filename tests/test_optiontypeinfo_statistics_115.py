"""Tests for the node #115 AsCustomSharedPtr<Statistics> model.

Target-grounded expectations from research/work-items/
RE-001-optiontypeinfo-statistics-115: the builder's field layout,
the manager's op dispatch, the invoker's "id" fast path vs forward
path, and the counted release rule. Run: python3 tests/test_optiontypeinfo_statistics_115.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import optiontypeinfo_statistics_115 as m

CHECKS = []


def check(name, cond):
    CHECKS.append((name, bool(cond)))
    if not cond:
        print("FAILED:", name)


def test_builder_layout():
    rec = m.build_record(0, 3, 1)
    check("record size", len(rec) == 24)
    check("offset field", rec["+0x00"] == 0)
    check("reserved +0x08 zero", rec["+0x08"] == 0)
    check("reserved +0x10 zero", rec["+0x10"] == 0)
    check("manager hook", rec["+0x18"] == 0x606FA80)
    check("invoker hook", rec["+0x20"] == 0x60780A0)
    check("reserved +0x28 zero", rec["+0x28"] == 0)
    check("reserved +0xa0 zero", rec["+0xa0"] == 0)
    check("type is 22", rec["+0xa8"] == 22)
    check("verification field", rec["+0xac"] == 3)
    # 0x6071526 `or $0x4,%ch` sets bit 0x400 before the store.
    check("flags field", rec["+0xb0"] == 0x401)
    # The installing call site (0x6074d8f) uses offset 0,
    # verification 3, flags 1; a different caller would differ only
    # in those three fields.
    rec2 = m.build_record(0x40, 0, 2)
    check("offset varies", rec2["+0x00"] == 0x40)
    check("verification varies", rec2["+0xac"] == 0)
    check("flags vary", rec2["+0xb0"] == 0x402)
    check("flags zero still shared",
          m.build_record(0, 3, 0)["+0xb0"] == 0x400)
    check("flags 0x400 idempotent",
          m.build_record(0, 3, 0x400)["+0xb0"] == 0x400)
    check("flags wrap at dword width",
          m.build_record(0, 3, (1 << 32) + 1)["+0xb0"] == 0x401)
    check("hooks fixed", rec2["+0x18"] == 0x606FA80
          and rec2["+0x20"] == 0x60780A0 and rec2["+0xa8"] == 22)


def test_builder_manager_call_noop():
    code, writes = m.builder_manager_call()
    check("manager call returns 0", code == 0)
    check("manager call writes nothing", writes == [])


def test_manager_ops():
    value, code = m.manager(0)
    check("op0 returns typeinfo", value == 0x64D2D38 and code == 0)
    value, code = m.manager(1, functor_ptr=0xDEAD)
    check("op1 copies functor ptr", value == 0xDEAD and code == 0)
    for op in (2, 3, 4, 99):
        value, code = m.manager(op, functor_ptr=0xDEAD)
        check("op%d no-op" % op, value is None and code == 0)


def test_counted_release():
    disposed = []
    destroyed = []
    cb = m.CountedBase(use=1, weak=1,
                       dispose=lambda c: disposed.append(1),
                       destroy=lambda c: destroyed.append(1))
    check("packed last", cb.packed() == 0x100000001)
    check("fast release disposes", cb.release(1, lambda c: None) is True)
    check("fast release zeroes counts", cb.use == 0 and cb.weak == 0)
    check("fast release ran dispose", disposed == [1])
    check("fast release ran destroy", destroyed == [1])
    # Non-last: use 3 -> 2, no dispose.
    cb2 = m.CountedBase(use=3, weak=1)
    check("shared release keeps object", cb2.release(0, lambda c: None) is False)
    check("use decremented", cb2.use == 2 and cb2.weak == 1)
    # Old use 1 (weak 2): dispose helper runs, object not destroyed.
    ran = []
    cb3 = m.CountedBase(use=1, weak=2)
    check("last-use release disposes", cb3.release(1, lambda c: ran.append(1)) is True)
    check("dispose helper ran", ran == [1])
    check("not destroyed", cb3.destroyed is False)


def test_invoker_id_fast_path():
    calls = []

    def host(*a):
        calls.append(a)

    cb = m.CountedBase(use=1, weak=1)
    slot = m.SharedPtr(obj="StatisticsImpl", control=cb)
    dest = [slot]
    out = m.Status(code=9, subcode=9, state="x")
    got = m.invoker(out, None, b"id", b"", dest, host)
    check("id path returns out", got is out)
    check("id path does not call host", calls == [])
    check("id path empties status", out.is_empty())
    check("id path zeroes slot", slot.obj is None and slot.control is None)
    check("id path disposed control", cb.disposed and cb.destroyed)
    # A null control block still has its slot zeroed: 0x6078111 stores
    # before the 0x6078114 test.
    bare = m.SharedPtr(obj="StatisticsImpl", control=None)
    m.invoker(m.Status(code=9), None, b"id", b"", [bare], host)
    check("id path zeroes slot without control", bare.is_null())
    # Non-empty name with id-string "id": forwards, no release.
    slot2 = m.SharedPtr(obj="StatisticsImpl", control=m.CountedBase())
    dest2 = [slot2]
    out2 = m.Status()
    m.invoker(out2, "cfg", b"id", b"BasicStatistics", dest2, host)
    check("id+name forwards", len(calls) == 1)
    check("forwarded slot kept", slot2.obj == "StatisticsImpl")
    # Wrong id-string: forwards.
    m.invoker(m.Status(), "cfg", b"ix", b"", [m.SharedPtr()], host)
    check("non-id forwards", len(calls) == 2)
    # Name length 1 with id-string: forwards (length gate is == 2).
    m.invoker(m.Status(), "cfg", b"i", b"", [m.SharedPtr()], host)
    check("short id forwards", len(calls) == 3)


def test_invoker_forward_to_host():
    seen = []

    def host(out, cfg, name, slot):
        seen.append((cfg, name))
        slot.obj = "created"
        slot.control = m.CountedBase()
        out.code, out.subcode, out.state = 0, 0, None

    slot = m.SharedPtr()
    dest = [slot]
    out = m.Status(code=5)
    got = m.invoker(out, "cfg", b"zz", b"BasicStatistics", dest, host)
    check("forward returns out", got is out)
    check("forward passes cfg", seen == [("cfg", b"BasicStatistics")])
    check("forward installs object", slot.obj == "created")
    check("forward empties status", out.is_empty())


def test_create_host_contract():
    out = m.Status(code=7)
    slot = m.SharedPtr()
    branch = m.create_host_contract(out, None, b"", slot)
    check("empty name is default branch", branch == "default")
    check("default installs StatisticsImpl", slot.obj == "StatisticsImpl")
    check("default empties status", out.is_empty())
    out2 = m.Status()
    slot2 = m.SharedPtr()
    branch2 = m.create_host_contract(out2, None, b"BasicStatistics", slot2)
    check("BasicStatistics is default branch", branch2 == "default")
    check("BasicStatistics installs", slot2.obj == "StatisticsImpl")
    out3 = m.Status()
    branch3 = m.create_host_contract(out3, None, b"SomethingElse", m.SharedPtr())
    check("other name is parse path", branch3 == "parse_path")


def test_native_width_exactness():
    for make in (lambda: m.build_record(True, 3, 1),
                 lambda: m.build_record(0, 3.0, 1),
                 lambda: m.manager(True),
                 lambda: m.manager(0.0),
                 lambda: m.Status(code=True),
                 lambda: m.Status(subcode=1.0),
                 lambda: m.CountedBase(use=True),
                 lambda: m.invoker(m.Status(), None, "id", b"",
                                   [None], lambda *a: None),
                 lambda: m.create_host_contract(
                     m.Status(), None, "BasicStatistics",
                     m.SharedPtr())):
        try:
            make()
        except ValueError:
            check("exactness refusal", True)
        else:
            check("exactness refusal", False)
    check("wide record fields wrap",
          m.build_record(1 << 32, (1 << 32) + 3, 1)["+0xac"] == 3)
    for make in (lambda: m.manager(1, functor_ptr=True),
                 lambda: m.manager(1, functor_ptr=1.0),
                 lambda: m.CountedBase(use=3, weak=1).release(
                     1.0, lambda c: None),
                 lambda: m.CountedBase(use=3, weak=1).release(
                     "x", lambda c: None)):
        try:
            make()
        except ValueError:
            check("stored-pointer/selector refusal", True)
        else:
            check("stored-pointer/selector refusal", False)
    check("wide functor pointer wraps",
          m.manager(1, functor_ptr=(1 << 64) | 0xDEAD)[0] == 0xDEAD)
    check("functor unread on no-op arms",
          m.manager(2, functor_ptr=True) == (None, 0))


def test_invoker_operand_shapes_exact():
    calls = []

    def host(*a):
        calls.append(a)

    # A bytearray id/name spelling must not take the release fast
    # path: refusal leaves slot, control and out untouched.
    cb = m.CountedBase(use=1, weak=1)
    slot = m.SharedPtr(obj="StatisticsImpl", control=cb)
    out = m.Status(code=9, subcode=9, state="x")
    for id_string, name_string in ((bytearray(b"id"), b""),
                                   (b"id", bytearray(b"")),
                                   (memoryview(b"id"), b"")):
        try:
            m.invoker(out, None, id_string, name_string, [slot], host)
        except ValueError:
            check("non-bytes id/name refused", True)
        else:
            check("non-bytes id/name refused", False)
    check("refused fast path kept slot",
          slot.obj == "StatisticsImpl" and slot.control is cb)
    check("refused fast path kept control", not cb.disposed)
    check("refused fast path kept out", out.code == 9)
    check("refused fast path never called host", calls == [])
    # Dest/out/slot shapes are exact, checked before any release.
    class Duck:
        pass
    for dest in ({0: slot}, (slot,), [slot, slot], "slot"):
        try:
            m.invoker(m.Status(), None, b"id", b"", dest, host)
        except ValueError:
            check("non-list dest refused", True)
        else:
            check("non-list dest refused", False)
    for make in (lambda: m.invoker(Duck(), None, b"id", b"", [slot], host),
                 lambda: m.invoker(m.Status(), None, b"id", b"",
                                   [Duck()], host),
                 lambda: m.invoker(m.Status(), None, b"zz", b"x",
                                   [m.SharedPtr()], None),
                 lambda: m.create_host_contract(
                     m.Status(), None, bytearray(b""), m.SharedPtr()),
                 lambda: m.create_host_contract(
                     Duck(), None, b"", m.SharedPtr())):
        try:
            make()
        except ValueError:
            check("invoker operand shape refused", True)
        else:
            check("invoker operand shape refused", False)
    check("shape refusals kept slot",
          slot.obj == "StatisticsImpl" and not cb.disposed)
    # Exact controls still hold on both arms.
    got = m.invoker(out, None, b"id", b"", [slot], host)
    check("exact fast path still releases",
          got is out and out.is_empty() and cb.disposed)


def test_invoker_cold_release_0x5d35070():
    # 0x607816b -> 0x5d35070: use=1, weak=2 runs _M_dispose() and decrements
    # weak_count 2 -> 1 without calling _M_destroy().
    events = []
    cb = m.CountedBase(use=1, weak=2,
                       dispose=lambda c: events.append("dispose"),
                       destroy=lambda c: events.append("destroy"))
    slot = m.SharedPtr(obj="StatisticsImpl", control=cb)
    out = m.Status(code=5)
    m.invoker(out, None, b"id", b"", [slot], lambda *a: None)
    check("cold release ran dispose", events == ["dispose"])
    check("cold release decremented weak 2->1", cb.use == 0 and cb.weak == 1)
    check("cold release kept control alive", cb.disposed and not cb.destroyed)

    # 0x5d3508a reloads weak_count AFTER _M_dispose(): if _M_dispose() drops
    # weak from 2 to 1, 0x5d35070 decrements 1 -> 0 and calls _M_destroy().
    events2 = []

    def drop_weak(c):
        events2.append("dispose")
        c.weak -= 1

    cb2 = m.CountedBase(use=1, weak=2,
                        dispose=drop_weak,
                        destroy=lambda c: events2.append("destroy"))
    slot2 = m.SharedPtr(obj="StatisticsImpl", control=cb2)
    m.invoker(m.Status(), None, b"id", b"", [slot2], lambda *a: None)
    check("cold release reloads weak after dispose",
          events2 == ["dispose", "destroy"])
    check("cold release zeroed weak and destroyed",
          cb2.use == 0 and cb2.weak == 0 and cb2.destroyed)

    # use=1, weak=0: 32-bit decrement wraps weak 0 -> 0xffffffff, no destroy.
    events3 = []
    cb3 = m.CountedBase(use=1, weak=0,
                        dispose=lambda c: events3.append("dispose"),
                        destroy=lambda c: events3.append("destroy"))
    slot3 = m.SharedPtr(obj="StatisticsImpl", control=cb3)
    m.invoker(m.Status(), None, b"id", b"", [slot3], lambda *a: None)
    check("cold release wraps weak 0->0xffffffff without destroy",
          events3 == ["dispose"] and cb3.weak == 0xFFFFFFFF and not cb3.destroyed)


def test_create_host_releases_previous_control():
    # 0x6077b92 loads the old control block and 0x6077bac..0x6077bea
    # releases it once the new pair is stored.
    for name in (b"", b"BasicStatistics"):
        events = []
        slot = m.SharedPtr(obj="old")
        out = m.Status(code=7, subcode=7, state="x")
        old = m.CountedBase(
            use=1, weak=1,
            dispose=lambda c: events.append(
                ("dispose", slot.obj, slot.control is not c,
                 out.is_empty(), c.packed())),
            destroy=lambda c: events.append(("destroy",)))
        slot.control = old
        m.create_host_contract(out, None, name, slot)
        check("host releases the previous sole owner after install",
              events == [("dispose", "StatisticsImpl", True, True, 0),
                         ("destroy",)])
        check("host installed a fresh control",
              slot.control is not old
              and slot.control.packed() == m.PACKED_LAST)
    # A shared previous block only loses one use count.
    shared = m.CountedBase(use=3, weak=1)
    m.create_host_contract(m.Status(), None, b"",
                           m.SharedPtr(obj="old", control=shared))
    check("host drops one use of a shared previous block",
          shared.use == 2 and shared.weak == 1 and not shared.disposed)
    # Last use with an outstanding weak count: 0x6077de0 cold helper.
    weak = m.CountedBase(use=1, weak=2)
    m.create_host_contract(m.Status(), None, b"",
                           m.SharedPtr(obj="old", control=weak))
    check("host cold release keeps a weakly held block",
          weak.use == 0 and weak.weak == 1
          and weak.disposed and not weak.destroyed)


def test_invoker_null_slot():
    # 0x6078109 dereferences the slot pointer without a null test.
    out = m.Status(code=9, subcode=9, state="x")
    try:
        m.invoker(out, None, b"id", b"", [None], lambda *a: None)
    except ValueError:
        check("id path refuses a null slot", True)
    else:
        check("id path refuses a null slot", False)
    check("null slot refusal keeps out",
          (out.code, out.subcode, out.state) == (9, 9, "x"))
    # The forward arm never dereferences it: 0x60780c8 only moves it.
    calls = []
    m.invoker(out, None, b"zz", b"", [None], lambda *a: calls.append(a))
    check("forward arm passes a null slot through",
          len(calls) == 1 and calls[0][3] is None)


def test_zero_pointer_qwords():
    for z in (0, 1 << 64):
        check("Status(state=%r) is empty" % (z,), m.Status(0, 0, z).is_empty())
        check("SharedPtr(obj=%r, control=%r) is null" % (z, z),
              m.SharedPtr(z, z).is_null())
        # 0x6078114: test %rbp,%rbp treats zero control qword as null
        slot = m.SharedPtr("obj", z)
        out = m.Status(5, 1, "old")
        m.invoker(out, None, b"id", b"", [slot], lambda *a: None,
                  selector_zero="unread")
        check("invoker id fast path clears zero-control slot (%r)" % (z,),
              slot.is_null() and out.is_empty())
        # 0x6078109: zero slot pointer qword faults on id fast path
        out2 = m.Status(9, 9, "x")
        try:
            m.invoker(out2, None, b"id", b"", [z], lambda *a: None)
        except ValueError:
            check("invoker id path refuses zero slot qword %r" % (z,), True)
        else:
            check("invoker id path refuses zero slot qword %r" % (z,), False)
        # 0x6077bac: create_host_contract skips release on zero previous control
        slot2 = m.SharedPtr("old", z)
        out3 = m.Status(4, 0, "err")
        arm = m.create_host_contract(out3, None, b"", slot2)
        check("create_host_contract installs over zero control (%r)" % (z,),
              arm == "default" and out3.is_empty()
              and slot2.obj == "StatisticsImpl" and slot2.control is not None)
    # bool False must not alias a null pointer qword
    check("Status(state=False) is not empty", not m.Status(0, 0, False).is_empty())
    check("SharedPtr(obj=False, control=False) is not null",
          not m.SharedPtr(False, False).is_null())
    try:
        m.invoker(m.Status(), None, b"id", b"", [m.SharedPtr("o", False)],
                  lambda *a: None)
    except ValueError:
        check("invoker refuses bool control", True)
    else:
        check("invoker refuses bool control", False)


def main():
    test_builder_layout()
    test_builder_manager_call_noop()
    test_manager_ops()
    test_counted_release()
    test_invoker_id_fast_path()
    test_invoker_forward_to_host()
    test_create_host_contract()
    test_native_width_exactness()
    test_invoker_operand_shapes_exact()
    test_invoker_cold_release_0x5d35070()
    test_create_host_releases_previous_control()
    test_invoker_null_slot()
    test_zero_pointer_qwords()
    failed = [n for n, ok in CHECKS if not ok]
    print("%d tests passed, %d failed" % (len(CHECKS) - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
