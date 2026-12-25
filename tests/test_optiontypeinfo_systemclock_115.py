"""Tests for the node #115 AsCustomSharedPtr<SystemClock> model.

Target-grounded expectations from research/work-items/
RE-001-optiontypeinfo-systemclock-115: the builder's field layout
and copy-helper install, the manager's op dispatch, the invoker's
"id" fast path vs forward path, the Status move-assignment, the
create host's adopt vs default dispatch, the accessor's combined
allocation, and the default initializer's registry insert.
Run: python3 tests/test_optiontypeinfo_systemclock_115.py
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

import optiontypeinfo_systemclock_115 as m

CHECKS = []


def check(name, cond):
    CHECKS.append((name, bool(cond)))
    if not cond:
        print("FAILED:", name)


def _record_with_members(offset=0, verification=1, flags=0x2000):
    rec = m.build_record(offset, verification, flags)
    rec["+0x08"] = {"functor": None, "manager": m.MANAGER,
                    "invoker": m.INVOKER}
    for member in ("+0x28", "+0x48", "+0x68", "+0x88"):
        rec[member] = {"functor": None, "manager": None, "invoker": None}
    return rec


def test_builder_layout():
    rec = m.build_record(0, 1, 0x2000)
    check("record size", len(rec) == 24)
    check("offset field", rec["+0x00"] == 0)
    check("reserved +0x08 zero", rec["+0x08"] == 0)
    check("reserved +0x10 zero", rec["+0x10"] == 0)
    check("manager hook", rec["+0x18"] == 0x5FCC660)
    check("invoker hook", rec["+0x20"] == 0x5FD4C30)
    check("reserved +0x28 zero", rec["+0x28"] == 0)
    check("reserved +0xa0 zero", rec["+0xa0"] == 0)
    check("type is 22", rec["+0xa8"] == 22)
    check("verification field", rec["+0xac"] == 1)
    check("flags field", rec["+0xb0"] == 0x2400)
    # The +0x04 padding dword is never written by the builder or
    # the copy helper, so it is absent from the model.
    check("padding +0x04 unwritten", "+0x04" not in rec)
    # The installing call site (0x5fd1a14) uses offset 0,
    # verification 1, flags 0x2000; a different caller would differ
    # only in those three fields.
    rec2 = m.build_record(0x40, 0, 2)
    check("offset varies", rec2["+0x00"] == 0x40)
    check("verification varies", rec2["+0xac"] == 0)
    check("flags vary", rec2["+0xb0"] == 0x402)
    check("hooks fixed", rec2["+0x18"] == 0x5FCC660
          and rec2["+0x20"] == 0x5FD4C30 and rec2["+0xa8"] == 22)


def test_builder_temp_cleanup_noop():
    code, writes = m.builder_temp_cleanup()
    check("temp cleanup returns 0", code == 0)
    check("temp cleanup writes nothing", writes == [])


def test_manager_ops():
    value, code = m.manager(0)
    check("op0 returns typeinfo", value == 0x64CDA00 and code == 0)
    value, code = m.manager(1, functor_ptr=0xDEAD)
    check("op1 copies functor ptr", value == 0xDEAD and code == 0)
    for op in (2, 3, 4, 99):
        value, code = m.manager(op, functor_ptr=0xDEAD)
        check("op%d no-op" % op, value is None and code == 0)
    # 0x5fcc664/0x5fcc668 test %edx only: bits above 31 are unread.
    check("op reads as a dword (get_type_info)",
          m.manager(1 << 32) == (0x64CDA00, 0))
    check("op reads as a dword (get_functor_ptr)",
          m.manager((1 << 32) + 1, functor_ptr=0xDEAD) == (0xDEAD, 0))
    check("op reads as a dword (clone no-op)",
          m.manager((1 << 32) + 2, functor_ptr=0xDEAD) == (None, 0))
    for op in (False, True, 0.0, 1.0):
        try:
            m.manager(op, functor_ptr=0xDEAD)
        except ValueError:
            check("non-integer op %r refused" % op, True)
        else:
            check("non-integer op %r refused" % op, False)


def test_builder_to_copy():
    # The call at 0x5fd0266 passes the builder temporary unchanged.
    for args in ((0, 1, 0x2000), (2**32 + 7, 2**32 + 1, 2**32 + 0x2000)):
        flat = m.build_record(*args)
        before = flat.copy()
        out = m.copy_record({"+0x04": "pad"}, flat)
        check("raw temporary unchanged", before == flat)
        check("offset and padding", out["+0x00"] == args[0] & 0xffffffff
              and out["+0x04"] == "pad")
        check("empty capture still installs the pair",
              out["+0x08"] == {"manager": 0x5FCC660, "invoker": 0x5FD4C30,
                               "functor": None})
        check("same projection as expanded input",
              out == m.copy_record({"+0x04": "pad"}, _record_with_members(*args)))

    class Observed(dict):
        def __getitem__(self, key):
            seen.append(key)
            return super().__getitem__(key)

    for given, expected in ((0, 0x400), (2, 0x402), (0x400, 0x400),
                            (0x2000, 0x2400), (0x2400, 0x2400),
                            (0xffffffff, 0xffffffff), ((1 << 32) + 2, 0x402)):
        flat = m.build_record(0, 1, given)
        check("shared flag is set before copy",
              flat["+0xb0"] == m.copy_record({}, flat)["+0xb0"] == expected)

    offsets = range(0x08, 0xA8, 0x20)
    for index in offsets:
        flat = Observed(m.build_record(0, 1, 0x2000))
        flat["+0x18"] = 1 << 64
        flat[f"+0x{index + 16:02x}"] = m.MANAGER
        flat[f"+0x{index + 24:02x}"] = m.INVOKER
        seen = []
        out = m.copy_record({}, flat)
        for off in offsets:
            member = out[f"+0x{off:02x}"]
            live = index == off
            check("manager qword selects member", member["manager"] ==
                  (m.MANAGER if live else None))
            check("invoker read only for a live manager",
                  (f"+0x{off + 24:02x}" in seen) == live and
                  member["invoker"] == (m.INVOKER if live else None))


def test_copy_record():
    src = _record_with_members(0, 1, 0x2000)
    out = {}
    got = m.copy_record(out, src)
    check("copy returns out", got is out)
    check("copy offset", out["+0x00"] == 0)
    check("copy installs manager", out["+0x08"]["manager"] == 0x5FCC660)
    check("copy installs invoker", out["+0x08"]["invoker"] == 0x5FD4C30)
    check("copy leaves member 1 empty", out["+0x28"]["manager"] is None)
    check("copy leaves member 4 empty", out["+0x88"]["invoker"] is None)
    check("copy type", out["+0xa8"] == 22)
    check("copy verification", out["+0xac"] == 1)
    check("copy flags", out["+0xb0"] == 0x2400)
    check("copy never writes padding", "+0x04" not in out)


def test_copy_record_valid_inline_members():
    # Valid-path control for the direct manager loads at 0x5e332de,
    # 0x5e3330e, 0x5e3334a, 0x5e33386 and 0x5e333c5. Every member is
    # inline storage; a live manager clones and copies its own pair.
    src = _record_with_members(0x40, 0, 2)
    for index, member in enumerate(("+0x08", "+0x28", "+0x48",
                                    "+0x68", "+0x88")):
        src[member] = {"functor": "functor-%d" % index,
                       "manager": m.MANAGER,
                       "invoker": m.INVOKER + index}
    out = m.copy_record({}, src)
    for index, member in enumerate(("+0x08", "+0x28", "+0x48",
                                    "+0x68", "+0x88")):
        check("copy valid inline member %d" % index,
              out[member] == src[member] and out[member] is not src[member])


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
    # 0x5fcdf86 movb $0x0,(%rsi) clears the source code byte too.
    check("move zeroes src code byte", src.code == 0)
    wide = m.status_move(m.Status(), m.Status(code=0x103))
    check("move copies the code at byte width", wide.code == 3)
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


def test_invoker_id_fast_path():
    calls = []

    def host(*a):
        calls.append(a)

    cb = m.CountedBase(use=1, weak=1)
    slot = m.SharedPtr(obj="PosixClock", control=cb)
    dest = [slot]
    out = m.Status(code=9, subcode=9, state="x")
    got = m.invoker(out, None, b"id", b"", dest, host)
    check("id path returns out", got is out)
    check("id path does not call host", calls == [])
    check("id path empties status", out.is_empty())
    check("id path zeroes slot", slot.obj is None and slot.control is None)
    check("id path disposed control", cb.disposed and cb.destroyed)
    # Non-empty name with id-string "id": forwards, no release.
    slot2 = m.SharedPtr(obj="PosixClock", control=m.CountedBase())
    dest2 = [slot2]
    out2 = m.Status()
    m.invoker(out2, "cfg", b"id", b"SystemClock", dest2, host)
    check("id+name forwards", len(calls) == 1)
    check("forwarded slot kept", slot2.obj == "PosixClock")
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
    got = m.invoker(out, "cfg", b"zz", b"SystemClock", dest, host)
    check("forward returns out", got is out)
    check("forward passes cfg", seen == [("cfg", b"SystemClock")])
    check("forward installs object", slot.obj == "created")
    check("forward empties status", out.is_empty())


def _make_current(name_70=b"SystemClock", name_90=None, predicate=None,
                  slot_90_default=True):
    clock = m.Clock(name_70=name_70, name_90=name_90,
                    predicate_80=predicate,
                    slot_90_is_default=slot_90_default)
    control = m.CountedBase(use=1, weak=1)
    return m.SharedPtr(obj=clock, control=control)


def _noop_translator(status=m.Status(), name=b"", option_count=0):
    def tr(cfg, nm):
        return status, name, option_count
    return tr


def _noop_factory(status=m.Status()):
    def fac(field, name, slot):
        return status
    return fac


def _noop_second(status=m.Status()):
    def sec(intermediate, cfg, obj, cur):
        return status
    return sec


def test_host_adopts_by_slot_0x70_name():
    current = _make_current()
    dest = m.SharedPtr(obj="old", control=m.CountedBase())
    out = m.Status(code=7)
    got = m.create_host(out, {"byte_1": False}, b"SystemClock", dest,
                        current, _noop_translator(), _noop_factory(),
                        _noop_second())
    check("adopt returns out", got is out)
    check("adopt empties status", out.is_empty())
    check("adopt installs current", dest.obj is current.obj)
    check("adopt installs control", dest.control is current.control)


def test_host_adopts_by_slot_0x90_name():
    current = _make_current(name_70=b"Other", name_90=b"SystemClock",
                            slot_90_default=False)
    dest = m.SharedPtr()
    out = m.Status()
    m.create_host(out, {"byte_1": False}, b"SystemClock", dest, current,
                  _noop_translator(), _noop_factory(), _noop_second())
    check("slot-0x90 adopt installs", dest.obj is current.obj)
    check("slot-0x90 adopt empties status", out.is_empty())

    # 0x5fd4750 / 0x5fd4a40 and 0x5d2e79f / 0x5d2e7c5 measure slot 0x70 and
    # slot 0x90 const char* with strlen@plt (stopping at first NUL) and
    # compare against std::string name_string length + memcmp.
    nul_clock = m.Clock(name_70=b"SystemClock\x00tail",
                        name_90=b"Alias\x00extra", slot_90_is_default=False)
    check("predicate slot-0x70 truncates at first NUL",
          m.default_slot_0x80_predicate(nul_clock, b"SystemClock") is True)
    check("predicate slot-0x70 rejects embedded NUL in std::string input",
          m.default_slot_0x80_predicate(nul_clock, b"SystemClock\x00tail") is False)
    check("predicate slot-0x90 truncates at first NUL",
          m.default_slot_0x80_predicate(nul_clock, b"Alias") is True)
    check("predicate slot-0x90 rejects embedded NUL in std::string input",
          m.default_slot_0x80_predicate(nul_clock, b"Alias\x00extra") is False)

    cur_nul = _make_current(name_70=b"SystemClock\x00tail",
                            name_90=b"Alias\x00extra", slot_90_default=False)
    d1, o1 = m.SharedPtr(), m.Status(code=7)
    m.create_host(o1, {"byte_1": False}, b"SystemClock", d1, cur_nul,
                  _noop_translator(), _noop_factory(), _noop_second())
    check("create_host adopts slot-0x70 truncated at first NUL",
          d1.obj is cur_nul.obj and o1.is_empty())
    d2, o2 = m.SharedPtr(), m.Status(code=7)
    m.create_host(o2, {"byte_1": False}, b"Alias", d2, cur_nul,
                  _noop_translator(), _noop_factory(), _noop_second())
    check("create_host adopts slot-0x90 truncated at first NUL",
          d2.obj is cur_nul.obj and o2.is_empty())
    d3, o3 = m.SharedPtr(), m.Status()
    m.create_host(o3, {"byte_1": False}, b"SystemClock\x00tail", d3, cur_nul,
                  _noop_translator(status=m.Status(code=5)),
                  _noop_factory(), _noop_second())
    check("create_host does not adopt std::string carrying embedded NUL tail",
          d3.obj is None and o3.code == 5)


def test_host_predicate_false_goes_default():
    current = _make_current(predicate=lambda nm: False)
    dest = m.SharedPtr()
    out = m.Status()
    trans_status = m.Status(code=3, subcode=1, state="t")
    m.create_host(out, {"byte_1": False}, b"SystemClock", dest, current,
                  _noop_translator(status=trans_status),
                  _noop_factory(), _noop_second())
    check("predicate false moves translator status", out.code == 3)
    check("predicate false keeps slot empty", dest.obj is None)


def test_host_default_translator_error():
    current = _make_current(name_70=b"Other")
    dest = m.SharedPtr()
    out = m.Status()
    trans_status = m.Status(code=5, subcode=0, state="bad")
    m.create_host(out, {"byte_1": False}, b"Unknown", dest, current,
                  _noop_translator(status=trans_status),
                  _noop_factory(), _noop_second())
    check("translator error moves status", out.code == 5)
    check("translator error moves state", out.state == "bad")


def test_host_default_factory_success():
    current = _make_current(name_70=b"Other")
    dest = m.SharedPtr()
    out = m.Status(code=9)
    calls = []

    def factory(field, name, slot):
        calls.append(name)
        slot.obj = "created-clock"
        slot.control = m.CountedBase()
        return m.Status()

    def second(intermediate, cfg, obj, cur):
        return m.Status()

    m.create_host(out, {"byte_1": False}, b"Emulated", dest, current,
                  _noop_translator(name=b"Emulated"), factory, second)
    check("factory called with translated name", calls == [b"Emulated"])
    check("factory installs clock", dest.obj == "created-clock")
    check("factory path empties status", out.is_empty())


def test_host_factory_not_supported_resets():
    current = _make_current(name_70=b"Other")
    dest = m.SharedPtr()
    out = m.Status(code=9)

    def factory(field, name, slot):
        return m.Status(code=3)

    m.create_host(out, {"byte_1": True}, b"Emulated", dest, current,
                  _noop_translator(name=b"Emulated"), factory,
                  _noop_second())
    check("not-supported with byte_1 empties status", out.is_empty())


def test_host_default_no_name_no_error_releases():
    current = _make_current(name_70=b"Other")
    old_cb = m.CountedBase(use=1, weak=1)
    dest = m.SharedPtr(obj="old", control=old_cb)
    out = m.Status(code=9)
    m.create_host(out, {"byte_1": False}, b"Unknown", dest, current,
                  _noop_translator(), _noop_factory(), _noop_second())
    check("no-name no-error releases slot", dest.obj is None)
    check("no-name no-error disposes old", old_cb.disposed)
    check("no-name no-error empties status", out.is_empty())


def test_host_error_path_builds_status():
    calls = []

    def builder(code, message, detail):
        calls.append((code, message, detail))
        return m.Status(code=code, state=message + detail)

    for count in (1, (1 << 64) + 1, (1 << 64) - 1):
        for hook in (None, builder):
            calls.clear()
            current = _make_current(name_70=b"Other")
            old = m.CountedBase()
            dest = m.SharedPtr("kept", old)
            out = m.Status()
            m.create_host(out, {"byte_1": True}, b"Unknown", dest, current,
                          _noop_translator(option_count=count), _noop_factory(),
                          _noop_second(), error_status_builder=hook)
            check("empty ID with options is NotSupported",
                  out.code == 3 and out.state == b"Cannot reset object ")
            check("count never passed as detail", calls == (
                [(3, b"Cannot reset object ", b"")] if hook else []))
            check("refused reset keeps slot and balances reference",
                  dest.obj == "kept" and dest.control is old and
                  old.use == current.control.use == 1)
    for status, name in ((m.Status(5), b""), (m.Status(), b"clock")):
        out = m.Status()
        m.create_host(out, {}, b"Unknown", m.SharedPtr(), _make_current(),
                      _noop_translator(status, name, object()), _noop_factory(),
                      _noop_second())
        check("options unread outside empty ID success", out.code == (0 if name else 5))


def test_default_predicate():
    clock = m.Clock(name_70=b"SystemClock", name_90=b"Alt",
                    slot_90_is_default=False)
    check("default predicate empty is false",
          m.default_slot_0x80_predicate(clock, b"") is False)
    check("default predicate matches slot-0x70",
          m.default_slot_0x80_predicate(clock, b"SystemClock") is True)
    check("default predicate matches slot-0x90",
          m.default_slot_0x80_predicate(clock, b"Alt") is True)
    check("default predicate rejects other",
          m.default_slot_0x80_predicate(clock, b"Nope") is False)
    check("default predicate rejects slot-0x70 prefix",
          m.default_slot_0x80_predicate(clock, b"System") is False)
    null_second = m.Clock(name_70=b"Other", name_90=None,
                          slot_90_is_default=False)
    check("default predicate retains slot-0x90 null test",
          m.default_slot_0x80_predicate(null_second, b"Alt") is False)
    check("default slot-0x90 is empty", m.default_slot_0x90_name() == b"")
    check("sentinel constants",
          m.SENTINEL_SLOT_0X80 == 0x5D2E770
          and m.SENTINEL_SLOT_0X90 == 0x5D2CA10)


def test_reset_clears_slot_before_release():
    # Differential valid-path controls for 0x5fd4c99..0x5fd4ca8 and
    # 0x5fd494b..0x5fd495c: release observes two cleared slot words and
    # the original Status; only after release does the caller clear Status.
    for atomic in (True, False):
        observed = []
        slot = m.SharedPtr("old", m.CountedBase(use=1, weak=2))
        out = m.Status(code=9)

        def invoker_dispose(cb):
            observed.append((slot.obj, slot.control, out.code))

        m.invoker(out, None, b"id", b"", [slot], lambda *args: None,
                  selector_zero=atomic, dispose_fn=invoker_dispose)
        check("invoker reset clears both words before release",
              observed == [(None, None, 9)])
        check("invoker reset clears status after release", out.is_empty())

        observed = []
        old = m.CountedBase(dispose=lambda cb: observed.append(
            (slot.obj, slot.control, out.code)))
        slot = m.SharedPtr("old", old)
        out = m.Status(code=9)
        current = _make_current(name_70=b"Other")
        m.create_host(out, {"byte_1": False}, b"Unknown", slot, current,
                      _noop_translator(), _noop_factory(), _noop_second(),
                      selector_zero=atomic)
        check("default reset clears both words before release",
              observed == [(None, None, 9)])
        check("default reset clears status after release",
              out.is_empty() and old.destroyed)


def test_accessor_slow_path():
    acc = m.ClockAccessor()
    control, slot = acc.current()
    check("accessor guard set", acc.guard is True)
    check("accessor returns control", acc.static_control is control)
    check("accessor packed counts", control.packed() == 0x100000001)
    check("accessor clock is PosixClock",
          slot.obj.name_70 == b"SystemClock")
    control2, slot2 = acc.current()
    check("accessor fast path returns same control", control2 is control)
    check("accessor fast path returns same slot object",
          slot2.obj is slot.obj)


def test_default_init_registers():
    registry = {}
    name = m.default_init(registry)
    check("default init returns name", name == b"SystemClock")
    check("default init registers SystemClock", b"SystemClock" in registry)
    check("registered clock name_70",
          registry[b"SystemClock"].name_70 == b"SystemClock")


def test_null_qword_pointers():
    # Pointer qwords spelled 0 / 2**64 are the same null as None only
    # where the target tests a pointer: Status state, shared_ptr
    # obj/control, internal std::function managers, and current/old
    # control blocks. Inline record members and required destination
    # storage are not nullable pointer arguments.
    check("shared ptr null qwords is null",
          m.SharedPtr(0, 2 ** 64).is_null())
    check("status null-qword state is empty",
          m.Status(0, 0, 0).is_empty())
    src = _record_with_members(0, 1, 0x2000)
    src["+0x08"] = {"functor": None, "manager": 0, "invoker": m.INVOKER}
    src["+0x28"] = {"functor": None, "manager": 2 ** 64,
                    "invoker": m.INVOKER}
    out = {}
    m.copy_record(out, src)
    check("copy null-qword manager not cloned",
          out["+0x08"]["manager"] is None)
    check("copy second null-qword manager not cloned",
          out["+0x28"]["manager"] is None
          and out["+0x28"]["invoker"] is None)
    slot = m.SharedPtr(obj="old", control=0)
    out_status = m.Status(code=9, subcode=9, state="x")
    m.invoker(out_status, None, b"id", b"", [slot], lambda *a: None)
    check("invoker null-qword control empties status",
          out_status.is_empty())
    check("empty control still clears object",
          slot.obj is None and slot.control is None)
    current = m.SharedPtr(
        obj=m.Clock(name_70=b"SystemClock"), control=0)
    dest = m.SharedPtr(obj="old", control=2 ** 64)
    out_status = m.Status(code=9)
    m.create_host(out_status, {"byte_1": False}, b"SystemClock", dest,
                  current, _noop_translator(), _noop_factory(),
                  _noop_second())
    check("adopt null-qword controls installs current",
          dest.obj is current.obj and out_status.is_empty())
    current = _make_current(name_70=b"Other")
    dest = m.SharedPtr(obj="old", control=0)
    out_status = m.Status(code=9)
    m.create_host(out_status, {"byte_1": False}, b"Unknown", dest,
                  current, _noop_translator(option_count=0), _noop_factory(),
                  _noop_second())
    check("zero option count clears both destination words",
          dest.obj is None and dest.control is None and out_status.is_empty())


def test_host_control_lifetime():
    for atomic in (True, False):
        def run(current, dest, name, translator):
            return m.create_host(m.Status(9), {"byte_1": False}, name, dest,
                                 current, translator, _noop_factory(),
                                 _noop_second(), selector_zero=atomic)

        for name in (b"", b"other"):
            cur = _make_current(predicate=lambda name: True)
            dest = m.SharedPtr("previous")
            status = run(cur, dest, name, _noop_translator(m.Status(5)))
            check("custom predicate accepts without name comparison",
                  status.is_empty() and dest.obj is cur.obj and dest.control is cur.control)
            check("adoption owns one extra reference", cur.control.use == 2)

        cur = _make_current()
        dest = m.SharedPtr("previous", cur.control)
        cur.control.use = 2
        run(cur, dest, b"SystemClock", _noop_translator())
        check("same control preserves count and installs object",
              cur.control.use == 2 and dest.obj is cur.obj)

        cur = _make_current()
        observed = []
        old = m.CountedBase(dispose=lambda cb: observed.append(
            (dest.obj is cur.obj, dest.control is cb, cur.control.use)))
        dest = m.SharedPtr("previous", old)
        run(cur, dest, b"SystemClock", _noop_translator())
        check("retain before disposal and publish control after disposal",
              observed == [(True, True, 3)] and old.destroyed and
              dest.control is cur.control and cur.control.use == 2)

        # Mixed controls exercise the independent tests at 0x5fd49a5
        # and 0x5fd49be without changing the publish order at 0x5fd49c8.
        cur = _make_current()
        dest = m.SharedPtr("unowned", None)
        status = run(cur, dest, b"SystemClock", _noop_translator())
        check("adopt old-null new-live retains and publishes control",
              status.is_empty() and dest.obj is cur.obj
              and dest.control is cur.control and cur.control.use == 2)

        cur = _make_current()
        cur.control = None
        observed = []
        old = m.CountedBase(dispose=lambda cb: observed.append(
            (dest.obj is cur.obj, dest.control is cb)))
        dest = m.SharedPtr("previous", old)
        status = run(cur, dest, b"SystemClock", _noop_translator())
        check("adopt old-live new-null releases before null publish",
              status.is_empty() and observed == [(True, True)]
              and old.destroyed and dest.obj is cur.obj
              and dest.control is None)

        cur = _make_current(predicate=lambda name: False)
        seen = []

        def fail(cfg, name):
            seen.append(cur.control.use)
            return m.Status(11), b"", None

        dest = m.SharedPtr("kept")
        status = run(cur, dest, b"SystemClock", fail)
        check("failed translation balances the captured reference",
              seen == [2] and status.code == 11 and cur.control.use == 1 and
              dest.obj == "kept")

        for null in (None, 0, 1 << 64):
            dest = m.SharedPtr("stale", null)
            cur = _make_current()
            status = run(cur, dest, b"", _noop_translator(option_count=null))
            check("empty translation resets an unowned object",
                  status.is_empty() and dest.obj is None and dest.control is None
                  and cur.control.use == 1)

        cur = _make_current()
        snapshot = cur.obj, cur.control

        def change_current(name):
            cur.obj, cur.control = m.Clock(), m.CountedBase()
            return True

        cur.obj.predicate_80 = change_current
        dest = m.SharedPtr()
        run(cur, dest, b"different", _noop_translator())
        check("adoption uses the captured pair",
              (dest.obj, dest.control) == snapshot and snapshot[1].use == 2
              and cur.control.use == 1)


def test_native_widths():
    # 0x5fd49ba addl / _M_release: use and weak are dwords.
    cb = m.CountedBase(use=1 << 32, weak=1)
    cb.release(True, lambda c: None)
    check("release wraps use at dword width", cb.use == 0xFFFFFFFF)
    cb = m.CountedBase(use=(1 << 32) + 1, weak=(1 << 32) + 1)
    check("packed counts read as dwords", cb.packed() == m.PACKED_LAST)

    def host(status, name=b"", factory=None, second=None, cfg=None):
        clock = m.Clock(name_70=b"SystemClock", slot_90_is_default=True)
        current = m.SharedPtr(clock, m.CountedBase(use=1, weak=1))
        out = m.Status(code=9)
        m.create_host(out, cfg or {}, b"other", m.SharedPtr(), current,
                      lambda c, n: (status, name, None), factory,
                      second or (lambda s, c, d, cur: m.Status()))
        return out

    # 0x5fd489f cmpb $0x0,0x20(%rsp).
    check("translator code tested at byte width",
          host(m.Status(code=0x100, state="t")).state is None)
    # 0x5fd4ace movzbl / 0x5fd4ad9 cmp $0x3,%al, 0x5fd4ac9 cmpb.
    unsupported = lambda f, n, s: m.Status(code=3, state="f")
    check("config byte 1 tested at byte width",
          host(m.Status(), b"x", unsupported,
               cfg={"byte_1": 0x100}).code == 3)
    check("config byte 1 set drops NotSupported",
          host(m.Status(), b"x", unsupported,
               cfg={"byte_1": 1}).code == 0)
    # 0x5fd4990 test %al,%al on the predicate result.
    clock = m.Clock(name_70=b"SystemClock", slot_90_is_default=True,
                    predicate_80=lambda n: 0x100)
    dest = m.SharedPtr()
    m.create_host(m.Status(), {}, b"other", dest,
                  m.SharedPtr(clock, m.CountedBase()),
                  lambda c, n: (m.Status(), b"", None), None, None)
    check("predicate result tested at byte width", dest.obj is None)


def test_cold_release_0x5d35070():
    # 0x5fd4ca1 -> 0x5d350c0 -> 0x5d35070: invoker slow-path release (use=1, weak=2)
    # calls _M_dispose(), decrements weak_count 2->1, does not call _M_destroy().
    events = []
    cb = m.CountedBase(use=1, weak=2,
                       dispose=lambda c: events.append("dispose"),
                       destroy=lambda c: events.append("destroy"))
    slot = m.SharedPtr(obj="PosixClock", control=cb)
    m.invoker(m.Status(code=5), None, b"id", b"", [slot], lambda *a: None)
    check("invoker cold release ran dispose", events == ["dispose"])
    check("invoker cold release decremented weak 2->1",
          cb.use == 0 and cb.weak == 1 and cb.disposed and not cb.destroyed)

    # 0x5fd49c3 (_adopt) -> 0x5d350c0 -> 0x5d35070: reloading weak after
    # _M_dispose() sees weak dropped 2->1 and invokes _M_destroy().
    events2 = []

    def drop_weak(c):
        events2.append("dispose")
        c.weak -= 1

    old_cb = m.CountedBase(use=1, weak=2,
                           dispose=drop_weak,
                           destroy=lambda c: events2.append("destroy"))
    dest = m.SharedPtr(obj="OldClock", control=old_cb)
    cur = _make_current()
    m.create_host(m.Status(), {}, b"SystemClock", dest, cur,
                  lambda *a: None, None, None)
    check("adopt cold release reloaded weak and destroyed",
          events2 == ["dispose", "destroy"]
          and old_cb.use == 0 and old_cb.weak == 0 and old_cb.destroyed)

    # 0x5fd4955 (default empty-map reset) with use=1, weak=0 wraps weak -> 0xffffffff.
    events3 = []
    cb3 = m.CountedBase(use=1, weak=0,
                        dispose=lambda c: events3.append("dispose"),
                        destroy=lambda c: events3.append("destroy"))
    dest3 = m.SharedPtr(obj="OldClock", control=cb3)
    m.create_host(m.Status(), {}, b"other", dest3, _make_current(),
                  lambda c, n: (m.Status(), b"", 0), None, None)
    check("default reset cold release wraps weak 0->0xffffffff without destroy",
          events3 == ["dispose"] and cb3.weak == 0xFFFFFFFF and not cb3.destroyed)


def test_status_move_subcode_u8_and_copy_record_u32():
    # 0x5fcdf7d..0x5fcdf89 copies both code (+0x00) and subcode (+0x01) as
    # single bytes (movzbl -> mov %al).
    dst = m.Status(code=1, subcode=2, state=b"old")
    src = m.Status(code=0x104, subcode=0x305, state=b"new")
    m.status_move(dst, src)
    check("status_move truncates code to low byte", dst.code == 4)
    check("status_move truncates subcode to low byte", dst.subcode == 5)
    check("status_move clears src fields", src.is_empty())
    # 0x5e332cf/0x5e33419/0x5e33427 copy offset, type, verification, and
    # flags at 32-bit dword width.
    src_rec = m.build_record(0, 0, 0)
    src_rec["+0x00"] = (1 << 32) | 0x18
    src_rec["+0xa8"] = (1 << 32) | 22
    src_rec["+0xac"] = (1 << 32) | 3
    src_rec["+0xb0"] = (1 << 32) | 0x401
    out_rec = m.copy_record({}, src_rec)
    check("copy_record masks offset to u32", out_rec["+0x00"] == 0x18)
    check("copy_record masks type to u32", out_rec["+0xa8"] == 22)
    check("copy_record masks verification to u32", out_rec["+0xac"] == 3)
    check("copy_record masks flags to u32", out_rec["+0xb0"] == 0x401)


def main():
    test_native_widths()
    test_builder_layout()
    test_builder_temp_cleanup_noop()
    test_manager_ops()
    test_builder_to_copy()
    test_copy_record()
    test_copy_record_valid_inline_members()
    test_status_move()
    test_counted_release()
    test_invoker_id_fast_path()
    test_invoker_forward_to_host()
    test_host_adopts_by_slot_0x70_name()
    test_host_adopts_by_slot_0x90_name()
    test_host_predicate_false_goes_default()
    test_host_default_translator_error()
    test_host_default_factory_success()
    test_host_factory_not_supported_resets()
    test_host_default_no_name_no_error_releases()
    test_host_error_path_builds_status()
    test_default_predicate()
    test_reset_clears_slot_before_release()
    test_accessor_slow_path()
    test_default_init_registers()
    test_null_qword_pointers()
    test_host_control_lifetime()
    test_cold_release_0x5d35070()
    test_status_move_subcode_u8_and_copy_record_u32()
    failed = [n for n, ok in CHECKS if not ok]
    print("%d tests passed, %d failed" % (len(CHECKS) - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
