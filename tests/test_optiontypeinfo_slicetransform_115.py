"""Tests for the node #115 AsCustomSharedPtr<SliceTransform> model.

Target-grounded expectations from research/work-items/
RE-001-optiontypeinfo-slicetransform-115: the builder's field layout
and its six-destroy cleanup (which differs from the SystemClock
sibling), the manager's op dispatch, the invoker's "id" fast path vs
forward path, the create host's translator/find/create dispatch with
its three code-4 error arms, the registry find's type-node match,
entry scan, parent recursion and miss, and the once initializer's
registration.
Run: python3 tests/test_optiontypeinfo_slicetransform_115.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import optiontypeinfo_slicetransform_115 as m

CHECKS = []


def check(name, cond):
    CHECKS.append((name, bool(cond)))
    if not cond:
        print("FAILED:", name)


def _record_with_members(offset=0x40, verification=2, flags=0x1100):
    rec = m.build_record(offset, verification, flags)
    rec["+0x08"] = {"functor": None, "manager": m.MANAGER,
                    "invoker": m.INVOKER}
    for member in ("+0x28", "+0x48", "+0x68", "+0x88"):
        rec[member] = {"functor": None, "manager": None, "invoker": None}
    return rec


def test_builder_layout():
    rec = m.build_record(0x40, 2, 0x1100)
    check("record size", len(rec) == 24)
    check("offset field", rec["+0x00"] == 0x40)
    check("reserved +0x08 zero", rec["+0x08"] == 0)
    check("reserved +0x10 zero", rec["+0x10"] == 0)
    check("manager hook", rec["+0x18"] == 0x607D190)
    check("invoker hook", rec["+0x20"] == 0x60809E0)
    check("reserved +0x28 zero", rec["+0x28"] == 0)
    check("reserved +0xa0 zero", rec["+0xa0"] == 0)
    check("type is 22", rec["+0xa8"] == 22)
    check("verification field", rec["+0xac"] == 2)
    # 0x6083a99 or $0x4,%ch sets 0x400 before the +0xb0 store.
    check("flags field", rec["+0xb0"] == 0x1500)
    # The +0x04 padding dword is never written by the builder or
    # the copy helper, so it is absent from the model.
    check("padding +0x04 unwritten", "+0x04" not in rec)
    # The second installing call site (0x6090205) uses offset 0xc0,
    # verification 2, flags 0; only those three fields differ.
    rec2 = m.build_record(0xC0, 2, 0)
    check("offset varies", rec2["+0x00"] == 0xC0)
    check("verification varies", rec2["+0xac"] == 2)
    check("flags vary", rec2["+0xb0"] == 0x400)
    check("kShared already set is unchanged",
          m.build_record(0, 0, 0x400)["+0xb0"] == 0x400)
    check("wide flags read as a dword",
          m.build_record(0, 0, 1 << 32)["+0xb0"] == 0x400)
    check("hooks fixed", rec2["+0x18"] == 0x607D190
          and rec2["+0x20"] == 0x60809E0 and rec2["+0xa8"] == 22)


def test_builder_temp_cleanup_noop():
    code, writes = m.builder_temp_cleanup()
    check("temp cleanup returns 0", code == 0)
    check("temp cleanup writes nothing", writes == [])
    # The six destroys are no-ops: the lambda's manager op 3 and
    # the zero members. The record destructor runs only on the
    # landing pad, never on the normal path.
    check("cleanup is not the record dtor",
          m.RECORD_DTOR == 0x5D3F950 and m.builder_temp_cleanup() == (0, []))


def test_manager_ops():
    value, code = m.manager(0)
    check("op0 returns typeinfo", value == 0x64D3018 and code == 0)
    value, code = m.manager(1, functor_ptr=0xDEAD)
    check("op1 copies functor ptr", value == 0xDEAD and code == 0)
    for op in (2, 3, 4, 99):
        value, code = m.manager(op, functor_ptr=0xDEAD)
        check("op%d no-op" % op, value is None and code == 0)


def test_copy_record():
    src = _record_with_members()
    out = {}
    got = m.copy_record(out, src)
    check("copy returns out", got is out)
    check("copy offset", out["+0x00"] == 0x40)
    check("copy installs manager", out["+0x08"]["manager"] == 0x607D190)
    check("copy installs invoker", out["+0x08"]["invoker"] == 0x60809E0)
    check("copy leaves member 1 empty", out["+0x28"]["manager"] is None)
    check("copy leaves member 4 empty", out["+0x88"]["invoker"] is None)
    check("copy type", out["+0xa8"] == 22)
    check("copy verification", out["+0xac"] == 2)
    check("copy flags", out["+0xb0"] == 0x1500)
    check("copy never writes padding", "+0x04" not in out)


def test_status_move():
    dst = m.Status(code=1, subcode=2, state="old")
    src = m.Status(code=3, subcode=4, state="new")
    got = m.status_move(dst, src)
    check("move returns dst", got is dst)
    check("move copies code", dst.code == 3)
    check("move copies subcode", dst.subcode == 4)
    check("move moves state", dst.state == "new")
    check("move zeroes src subcode", src.subcode == 0)
    check("move nulls src state", src.state is None)
    # 0x5fcdf86 movb $0x0,(%rsi) clears the source code byte.
    check("move zeroes src code byte", src.code == 0)
    check("moved-from status is empty", src.is_empty())
    # Self-move is a no-op.
    self_status = m.Status(code=5, subcode=6, state="keep")
    m.status_move(self_status, self_status)
    check("self-move is no-op",
          self_status.code == 5 and self_status.subcode == 6
          and self_status.state == "keep")


def test_counted_release():
    disposed = []
    destroyed = []
    cb = m.CountedBase(use=1, weak=1,
                       dispose=lambda c: disposed.append(1),
                       destroy=lambda c: destroyed.append(1))
    check("packed last", cb.packed() == 0x100000001)
    check("fast release disposes", cb.release(True, lambda c: None) is True)
    check("fast release zeroes counts", cb.use == 0 and cb.weak == 0)
    check("fast release ran dispose", disposed == [1])
    check("fast release ran destroy", destroyed == [1])
    # Non-last: use 3 -> 2, no dispose.
    cb2 = m.CountedBase(use=3, weak=1)
    check("shared release keeps object", cb2.release(False, lambda c: None) is False)
    check("use decremented", cb2.use == 2 and cb2.weak == 1)
    # Old use 1 (weak 2): dispose helper runs, object not destroyed.
    ran = []
    cb3 = m.CountedBase(use=1, weak=2)
    check("last-use release disposes", cb3.release(True, lambda c: ran.append(1)) is True)
    check("dispose helper ran", ran == [1])
    check("not destroyed", cb3.destroyed is False)
    # 0x61ca942 mov 0x8(%rbp),%eax / lea -0x1(%rax),%edx / cmp $0x1:
    # a zero use dword wraps and is not the last use.
    cb4 = m.CountedBase(use=0, weak=1)
    check("zero use count is not a last use",
          cb4.release(False, lambda c: ran.append(2)) is False)
    check("zero use count wraps at u32",
          cb4.use == 0xFFFFFFFF and cb4.weak == 1 and ran == [1])


def test_invoker_id_fast_path():
    calls = []

    def host(*a):
        calls.append(a)

    cb = m.CountedBase(use=1, weak=1)
    slot = m.SharedPtr(obj="old-transform", control=cb)
    dest = [slot]
    out = m.Status(code=9, subcode=9, state="x")
    got = m.invoker(out, None, b"id", b"", dest, host)
    check("id path returns out", got is out)
    check("id path does not call host", calls == [])
    check("id path empties status", out.is_empty())
    check("id path zeroes slot", slot.obj is None and slot.control is None)
    check("id path disposed control", cb.disposed and cb.destroyed)
    # Non-empty name with id-string "id": forwards, no release.
    slot2 = m.SharedPtr(obj="old-transform", control=m.CountedBase())
    dest2 = [slot2]
    out2 = m.Status()
    m.invoker(out2, "cfg", b"id", b"prefix_extractor", dest2, host)
    check("id+name forwards", len(calls) == 1)
    check("forwarded slot kept", slot2.obj == "old-transform")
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
    got = m.invoker(out, "cfg", b"zz", b"prefix_extractor", dest, host)
    check("forward returns out", got is out)
    check("forward passes cfg", seen == [("cfg", b"prefix_extractor")])
    check("forward installs object", slot.obj == "created")
    check("forward empties status", out.is_empty())


def _noop_translator(status=None, name=b""):
    def tr(cfg, nm, dest_obj):
        return (status if status is not None else m.Status(), name)
    return tr


def _noop_second(status=None):
    def sec(intermediate, cfg, obj, cur):
        return status if status is not None else m.Status()
    return sec


def _registry_with(factory, predicate=lambda key: True):
    return m.Registry(buckets=[(b"SliceTransform", [(predicate, factory)])])


def _factory_success(obj_value="created-transform"):
    def fac(name, obj_slot, detail):
        obj_slot["obj"] = obj_value
        return True
    return fac


def test_host_translator_error():
    dest = m.SharedPtr()
    out = m.Status(code=7)
    trans_status = m.Status(code=5, subcode=0, state="bad")
    m.create_host(out, {"byte_1": False}, b"prefix_extractor", dest,
                  _noop_translator(status=trans_status), m.Registry(),
                  _noop_second())
    check("translator error moves status", out.code == 5)
    check("translator error moves state", out.state == "bad")
    check("translator error keeps slot empty", dest.obj is None)


def test_host_empty_translated_name_releases():
    old_cb = m.CountedBase(use=1, weak=1)
    dest = m.SharedPtr(obj="old", control=old_cb)
    out = m.Status(code=9)
    m.create_host(out, {"byte_1": False}, b"prefix_extractor", dest,
                  _noop_translator(name=b""), m.Registry(), _noop_second())
    check("empty name releases slot", dest.obj is None)
    check("empty name disposes old", old_cb.disposed)
    check("empty name empties status", out.is_empty())

    # 0x61ca900 -> 0x61ca7c4 / 0x61caa58: when both translated and
    # options_map are empty, the host moves trans_status (0x60(%rsp))
    # into out, preserving subcode and state even when code == 0.
    old_cb2 = m.CountedBase(use=1, weak=1)
    dest2 = m.SharedPtr(obj="old2", control=old_cb2)
    out2 = m.Status(code=9)
    ts = m.Status(code=0, subcode=5, state=b"ok-note")
    m.create_host(out2, {"byte_1": False}, b"prefix_extractor", dest2,
                  lambda cfg, nm, cur: (ts, b"", {}), m.Registry(),
                  _noop_second())
    check("empty release moves trans_status subcode", out2.code == 0 and out2.subcode == 5)
    check("empty release moves trans_status state", out2.state == b"ok-note")
    check("empty release disposes old2", dest2.obj is None and old_cb2.disposed)

    # 0x61ca54d..0x61ca55d: or options_map._M_element_count (0xc8(%rsp))
    # with translated.size() (0xf8(%rsp)); empty translated name with
    # non-empty options_map must NOT release dest and must fall through
    # to find_registry(registry, b"").
    keep_cb = m.CountedBase(use=1, weak=1)
    dest3 = m.SharedPtr(obj="keep", control=keep_cb)
    out3 = m.Status()
    m.create_host(out3, {"byte_1": False}, b"prefix_extractor", dest3,
                  lambda cfg, nm, cur: (m.Status(), b"", {b"k": b"v"}),
                  m.Registry(), _noop_second())
    check("empty name with non-empty options misses registry with code 3",
          out3.code == 3 and out3.state == b"Could not load SliceTransform")
    check("empty name with non-empty options preserves dest on miss",
          dest3.obj == "keep" and not keep_cb.disposed)

    # Empty translated name with non-empty options_map invokes matching
    # factory and installs the newly created object.
    old_cb4 = m.CountedBase(use=1, weak=1)
    dest4 = m.SharedPtr(obj="old4", control=old_cb4)
    out4 = m.Status()
    seen_key = []

    def match_empty(key):
        seen_key.append(key)
        return key == b""

    m.create_host(out4, {"byte_1": False}, b"prefix_extractor", dest4,
                  lambda cfg, nm, cur: (m.Status(), b"", 1),
                  _registry_with(_factory_success("from-options"),
                                 predicate=match_empty),
                  _noop_second())
    check("empty name with non-empty options queries b''", seen_key == [b""])
    check("empty name with non-empty options installs created object",
          out4.is_empty() and dest4.obj == "from-options" and old_cb4.disposed)


def test_host_find_miss_code_3():
    dest = m.SharedPtr()
    out = m.Status()
    m.create_host(out, {"byte_1": False}, b"prefix_extractor", dest,
                  _noop_translator(name=b"prefix_extractor"),
                  m.Registry(), _noop_second())
    check("find miss code 3", out.code == 3)
    check("find miss message",
          out.state == b"Could not load SliceTransform prefix_extractor")


def test_host_factory_success_installs():
    dest = m.SharedPtr(obj="old", control=m.CountedBase())
    out = m.Status(code=9)
    m.create_host(out, {"byte_1": False}, b"prefix_extractor", dest,
                  _noop_translator(name=b"prefix_extractor"),
                  _registry_with(_factory_success()), _noop_second())
    check("factory installs object", dest.obj == "created-transform")
    check("factory installs control", dest.control is not None)
    check("factory control packed", dest.control.packed() == 0x100000001)
    check("factory control table", dest.control.table == 0x64D7888)
    check("factory path empties status", out.is_empty())


def test_host_factory_null_with_detail_code_4():
    def fac(name, obj_slot, detail):
        detail["text"] = b"factory said no"
        return False

    dest = m.SharedPtr()
    out = m.Status()
    m.create_host(out, {"byte_1": False}, b"prefix_extractor", dest,
                  _noop_translator(name=b"prefix_extractor"),
                  _registry_with(fac), _noop_second())
    check("null factory with detail code 4", out.code == 4)
    check("null factory detail message",
          out.state == b"factory said no prefix_extractor")


def test_host_factory_null_no_detail_code_4():
    def fac(name, obj_slot, detail):
        return False

    dest = m.SharedPtr()
    out = m.Status()
    m.create_host(out, {"byte_1": False}, b"prefix_extractor", dest,
                  _noop_translator(name=b"prefix_extractor"),
                  _registry_with(fac), _noop_second())
    check("null factory no detail code 4", out.code == 4)
    check("null factory no detail message",
          out.state == b"Could not load SliceTransform prefix_extractor")


def test_host_factory_unguarded_code_4():
    def fac(name, obj_slot, detail):
        # Returns non-null but leaves the object slot empty.
        return True

    dest = m.SharedPtr()
    out = m.Status()
    m.create_host(out, {"byte_1": False}, b"prefix_extractor", dest,
                  _noop_translator(name=b"prefix_extractor"),
                  _registry_with(fac), _noop_second())
    check("unguarded factory code 4", out.code == 4)
    check("unguarded factory message",
          out.state == b"Cannot make a shared SliceTransform "
                      b"from unguarded one  prefix_extractor")


def test_host_not_supported_resets():
    dest = m.SharedPtr()
    out = m.Status(code=9)

    def fac(name, obj_slot, detail):
        return False

    m.create_host(out, {"byte_1": True}, b"prefix_extractor", dest,
                  _noop_translator(name=b"prefix_extractor"),
                  m.Registry(), _noop_second())
    check("not-supported with byte_1 empties status", out.is_empty())


def test_host_second_translator_on_success():
    dest = m.SharedPtr()
    out = m.Status(code=9)
    seen = []

    def second(intermediate, cfg, obj, opts):
        seen.append((obj, opts))
        return m.Status(code=0, subcode=0, state=None)

    opts = {b"prefix_length": b"4"}
    m.create_host(out, {"byte_1": False}, b"prefix_extractor", dest,
                  lambda cfg, nm, cur: (m.Status(), b"prefix_extractor", opts),
                  _registry_with(_factory_success()), second)
    check("second translator sees installed object and options_map",
          seen == [("created-transform", opts)])
    check("success path empties status", out.is_empty())

    # 2-tuple translator defaults options_map to empty dict {}.
    seen2 = []
    dest2 = m.SharedPtr()
    out2 = m.Status(code=9)
    m.create_host(out2, {"byte_1": False}, b"prefix_extractor", dest2,
                  _noop_translator(name=b"prefix_extractor"),
                  _registry_with(_factory_success("created-2")),
                  lambda intermediate, cfg, obj, o: (
                      seen2.append((obj, o)) or m.Status()))
    check("second translator defaults options_map to empty dict",
          seen2 == [("created-2", {})])


def test_host_failed_factory_destroys_leftover_obj_slot():
    # 0x61ca674 -> 0x61caa68 -> 0x61ca743..0x61ca74f: if a failing
    # factory populates 0x58(%rsp) before returning NULL, the host
    # epilogue destroys the un-released unique_ptr after building the
    # code-4 Status and before returning.
    events = []

    class _GuardedObj:
        def destroy(self):
            events.append("destroy")

    captured_slot = []

    def failing_factory(name, obj_slot, detail):
        captured_slot.append(obj_slot)
        obj_slot["obj"] = _GuardedObj()
        detail["text"] = b"init failed"
        return False

    def recording_builder(code, msg1, msg2):
        events.append(("status", code))
        return m.status_from_message(code, msg1, msg2)

    dest = m.SharedPtr()
    out = m.Status()
    m.create_host(out, {"byte_1": False}, b"prefix_extractor", dest,
                  _noop_translator(name=b"prefix_extractor"),
                  _registry_with(failing_factory), _noop_second(),
                  error_status_builder=recording_builder)
    check("failed factory status code 4",
          out.code == 4 and out.state == b"init failed prefix_extractor")
    check("failed factory builds status before destroying leftover obj",
          events == [("status", 4), "destroy"])
    check("failed factory clears obj_slot",
          captured_slot[0]["obj"] is None and dest.obj is None)


def test_find_type_match_and_predicate_scan():
    calls = []

    def fac_a(name, obj_slot, detail):
        calls.append("a")
        return True

    def fac_b(name, obj_slot, detail):
        calls.append("b")
        return True

    entries = [(lambda key: False, fac_a), (lambda key: True, fac_b)]
    registry = m.Registry(buckets=[(b"SliceTransform", entries)])
    got = m.find_registry(registry, b"prefix_extractor")
    check("find returns second matching entry", got is fac_b)
    check("find skipped non-matching entry", calls == [])


def test_find_type_mismatch_misses():
    registry = m.Registry(buckets=[(b"OtherType", [(lambda k: True, 1)])])
    check("find misses other type", m.find_registry(registry, b"x") is None)


def test_find_parent_recursion():
    parent = m.Registry(buckets=[(b"SliceTransform",
                                  [(lambda k: True, "parent-factory")])])
    child = m.Registry(buckets=[(b"OtherType", [])], parent=parent)
    check("find recurses to parent",
          m.find_registry(child, b"prefix_extractor") == "parent-factory")


def test_find_miss_returns_none():
    registry = m.Registry(buckets=[(b"SliceTransform",
                                    [(lambda k: False, "never")])])
    check("find misses when predicate false",
          m.find_registry(registry, b"prefix_extractor") is None)
    # A type node with no matching entry leaves the function empty
    # (0x61c9fb2), so the walk goes on to the previous library
    # (0x61c9f02) and then to the parent (0x61c9f1d).
    hit = (b"SliceTransform", [(lambda k: True, "earlier")])
    miss = (b"SliceTransform", [(lambda k: False, "never")])
    check("find continues past a non-matching type node",
          m.find_registry(m.Registry(buckets=[hit, miss]), b"x") == "earlier")
    check("find reaches the parent past a non-matching type node",
          m.find_registry(m.Registry(
              buckets=[miss], parent=m.Registry(buckets=[hit])),
              b"x") == "earlier")
    check("find misses empty registry",
          m.find_registry(m.Registry(), b"prefix_extractor") is None)


def test_default_init_registers():
    registry = m.Registry()
    name = m.default_init(registry)
    check("default init returns name", name == b"SliceTransform")
    got = m.find_registry(registry, b"prefix_extractor")
    check("default init registers factory", got is not None)
    obj_slot = {"obj": None}
    detail = {"text": None}
    check("default factory creates", got(b"prefix_extractor", obj_slot, detail) is True)
    check("default factory object",
          obj_slot["obj"] == "default-slice-transform")


def test_exactness_hardening():
    for make in (lambda: m.build_record(True, 2, 0),
                 lambda: m.manager(True),
                 lambda: m.manager(1, functor_ptr=1.0),
                 lambda: m.Status(code=True),
                 lambda: m.CountedBase(use=True),
                 lambda: m.SharedPtr(object(), None),
                 lambda: m.find_registry(m.Registry(), "key")):
        try:
            make()
        except ValueError:
            check("non-exact spelling refused", True)
        else:
            check("non-exact spelling refused", False)
    # A bad source member refuses copy_record before out changes.
    src = _record_with_members()
    src["+0xb0"] = True
    out = {"keep": 1}
    try:
        m.copy_record(out, src)
    except ValueError:
        check("refused copy leaves out untouched", out == {"keep": 1})
    else:
        check("refused copy leaves out untouched", False)
    # False/0.0 members are not the empty member; falsy non-list
    # buckets refuse; mutated hooks refuse before counts zero.
    for bad_member in (False, 0.0):
        src = _record_with_members()
        src["+0x28"] = bad_member
        out = {"keep": 1}
        try:
            m.copy_record(out, src)
        except ValueError:
            check("bool/float member refused, out untouched",
                  out == {"keep": 1})
        else:
            check("bool/float member refused, out untouched", False)
    for bad_buckets in (False, 0, 0.0, ""):
        try:
            m.Registry(buckets=bad_buckets)
        except ValueError:
            check("falsy non-list buckets refused", True)
        else:
            check("falsy non-list buckets refused", False)
    check("empty registry still constructs",
          m.Registry().buckets == [] and m.Registry(buckets=[]).buckets == [])
    counted = m.CountedBase(use=1, weak=1)
    counted.dispose = "bad"
    try:
        counted.release(True, lambda c: None)
    except ValueError:
        check("mutated hook refused before counts zero",
              (counted.use, counted.weak) == (1, 1))
    else:
        check("mutated hook refused before counts zero", False)
    # Cyclic parent registry refuses instead of recursing.
    reg = m.Registry()
    reg.parent = reg
    try:
        m.find_registry(reg, b"x")
    except ValueError:
        check("cyclic registry refused", True)
    else:
        check("cyclic registry refused", False)


def main():
    test_builder_layout()
    test_builder_temp_cleanup_noop()
    test_manager_ops()
    test_copy_record()
    test_status_move()
    test_counted_release()
    test_invoker_id_fast_path()
    test_invoker_forward_to_host()
    test_host_translator_error()
    test_host_empty_translated_name_releases()
    test_host_find_miss_code_3()
    test_host_factory_success_installs()
    test_host_factory_null_with_detail_code_4()
    test_host_factory_null_no_detail_code_4()
    test_host_factory_unguarded_code_4()
    test_host_not_supported_resets()
    test_host_second_translator_on_success()
    test_host_failed_factory_destroys_leftover_obj_slot()
    test_find_type_match_and_predicate_scan()
    test_find_type_mismatch_misses()
    test_find_parent_recursion()
    test_find_miss_returns_none()
    test_default_init_registers()
    test_exactness_hardening()
    failed = [n for n, ok in CHECKS if not ok]
    # A multi-dimensional (or 0-d) C-contiguous memoryview must
    # refuse: cast("B") would flatten it into a byte string
    # nobody supplied flat.
    import optiontypeinfo_slicetransform_115 as _mod
    _flat = bytes(range(64))
    for _view in (memoryview(_flat).cast('B', shape=[8, 8]),
                  memoryview(_flat).cast('B', shape=[64, 1]),
                  memoryview(b'a').cast('B', shape=[])):
        try:
            _mod._bytes(_view, 'buffer')
        except ValueError:
            check('multi-dimensional memoryview refused', True)
        else:
            check('multi-dimensional memoryview refused', False)
    check('plain 1-D memoryview still reads', _mod._bytes(memoryview(_flat), 'buffer') == _flat)
    check('wide-format 1-D memoryview still reads', _mod._bytes(memoryview(b'abcd').cast('H'), 'buffer') == b'abcd')
    class _LyingBytes(bytes):
        def __bytes__(self):
            return b"\x01" + b"\x00" * 15
    class _LyingBytearray(bytearray):
        def __bytes__(self):
            return b"\x01" + b"\x00" * 15
    for _bad in (_LyingBytes(b"\x00" * 16), _LyingBytearray(16)):
        try:
            m.find_registry(m.Registry(), _bad)
        except ValueError:
            check('buffer subclass spelling refused', True)
        else:
            check('buffer subclass spelling refused', False)
    check('exact bytearray still reads', m.find_registry(m.Registry(), bytearray(b'SliceTransform')) is None)

    # Zero pointer qwords (0, 1 << 64) are null; bool False is refused.
    for _z in (0, 1 << 64):
        _st = m.Status(0, 0, _z)
        check("Status(state=%r) is empty" % (_z,), _st.state is None and _st.is_empty())
        _st.state = _z
        _dst_st = m.Status(4, 0, "old")
        m.status_move(_dst_st, _st)
        check("status_move normalizes zero state %r" % (_z,), _dst_st.state is None)
        _sp = m.SharedPtr(_z, _z)
        check("SharedPtr(%r, %r) is empty" % (_z, _z), _sp.obj is None and _sp.control is None)
        _sp.control = _z
        _sp.release()
        check("SharedPtr.release handles mutated zero control %r" % (_z,), _sp.control is None)
        _reg = m.Registry([], parent=_z)
        _reg.parent = _z
        check("find_registry stops on zero parent %r" % (_z,), m.find_registry(_reg, b"x") is None)
        _rec = m.build_record(0, 0, 0)
        _rec["+0x08"] = {"manager": _z, "invoker": 1, "functor": 0}
        _rec["+0x28"] = _z
        _copied = m.copy_record({}, _rec)
        check("copy_record treats zero manager/member %r as empty" % (_z,),
              _copied["+0x08"]["manager"] is None and _copied["+0x28"]["manager"] is None)
        # create_host: factory returning True with zero obj_slot['obj'] -> code 4
        def _null_factory(nm, slot, det, _z=_z):
            slot["obj"] = _z
            return True
        _reg2 = m.Registry([(b"SliceTransform", [(lambda k: True, _null_factory)])])
        _out_h = m.Status()
        m.create_host(_out_h, {}, b"x", m.SharedPtr(),
                      lambda cfg, nm, o: (m.Status(), b"x"), _reg2,
                      lambda *a: m.Status())
        check("create_host treats zero obj_slot['obj'] %r as unguarded null" % (_z,),
              _out_h.code == 4)
    for _fn, _lbl in (
        (lambda: m.Status(0, 0, False), "Status refuses bool False state"),
        (lambda: m.Registry([], parent=False), "Registry refuses bool False parent"),
    ):
        try:
            _fn()
            check(_lbl, False)
        except ValueError:
            check(_lbl, True)
    failed = [n for n, ok in CHECKS if not ok]
    print("%d tests passed, %d failed" % (len(CHECKS) - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
