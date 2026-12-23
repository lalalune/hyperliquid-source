"""Tests for the node #115 chain-walk model (0x5d51ea0).

Target-grounded expectations: the both-zero gate and its exact
zeroed bytes, the setup argument order, the sentinel/differing
slot walk (first differing node wins, fifth node unconditional),
the SSO disposal rule, and the input guards. Run from the
repository root:

    python3 tests/test_chain_walk_51ea0_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import chain_walk_51ea0_115 as m
from chain_walk_51ea0_115 import (MAX_NODES, SENTINEL_ADDRESS, Node,
                                  TempString, chain_walk)

CHECKS = []
SENTINEL = 0x1111


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def run(dest, source, sentinel=SENTINEL):
    calls = []
    events = []

    def setup1(field_0x330, src):
        calls.append(("setup1", field_0x330, src is source))
        return "setup1-value"

    def setup2(slot, value):
        calls.append(("setup2", slot, value))
        return TempString("heap-ptr", 7, False)

    def virtual(dst, node, temp):
        calls.append(("virtual", node.name, temp.pointer))

    result = chain_walk(dest, source, sentinel, setup1, setup2,
                        virtual, events)
    return result, events, calls


def source_with(head, f418=1, f420=0):
    return {"field_0x418": f418, "field_0x420": f420,
            "field_0x330": "field-330", "head": head}


def chain(slots):
    head = None
    for name, slot in reversed(list(enumerate(slots))):
        head = Node("n%d" % name, slot, head)
    return head


def native_width_exactness():
    # Gate fields, sentinel/node slots and temp capacity are
    # qwords: bool must not alias 1; field_0x420 stays unread
    # when field_0x418 is nonzero.
    for fn in (lambda: TempString("p", True, False),
               lambda: run(bytearray(16),
                           source_with(chain([SENTINEL]), f418=True)),
               lambda: run(bytearray(16),
                           source_with(chain([SENTINEL]), f418=0,
                                       f420=True)),
               lambda: run(bytearray(16),
                           source_with(chain([True]))),
               lambda: run(bytearray(16),
                           source_with(chain([SENTINEL])),
                           sentinel=True)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool native field not refused")
    check("field_0x420 unread when 0x418 nonzero",
          run(bytearray(16),
              source_with(chain([0x2222]), f418=1, f420=True))[0]
          == "returned")


def malformed_shapes_refused_before_mutation():
    # A short dest would be half-zeroed before IndexError and a
    # non-list events would raise only after zeroing; a non-callable
    # virtual was discovered only after both setup calls ran.
    dest = bytearray(b"\xaa" * 10)
    try:
        run(dest, source_with(chain([1]), 0, 0))
    except ValueError:
        pass
    else:
        raise AssertionError("short dest not refused")
    check("short dest untouched", dest == bytearray(b"\xaa" * 10))

    dest = bytearray(b"\xaa" * 16)
    try:
        chain_walk(dest, source_with(chain([1]), 0, 0), SENTINEL,
                   lambda a, s: "v",
                   lambda a, s: TempString("p", 7, False),
                   lambda d, n, t: None, ())
    except ValueError:
        pass
    else:
        raise AssertionError("non-list events not refused")
    check("dest untouched on bad events",
          dest == bytearray(b"\xaa" * 16))

    calls = []
    events = []
    try:
        chain_walk(bytearray(16), source_with(chain([9])), SENTINEL,
                   lambda a, s: calls.append("setup1"),
                   lambda a, s: calls.append("setup2"),
                   None, events)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable virtual not refused")
    check("no setup ran on bad virtual", calls == [] and events == [])

    # The zero gate makes no calls, so non-callable callees stay
    # unread there.
    dest = bytearray(b"\xaa" * 16)
    events = []
    chain_walk(dest, source_with(chain([1]), 0, 0), SENTINEL,
               None, None, None, events)
    check("zero gate ignores unread callees",
          events == ["zero path: destination bytes 0-5, 8-15 zeroed"])


def temp_inline_and_missing_fields_refused():
    # inline spells the native SSO pointer comparison: a truthy
    # 1/"false" claimed inline form and skipped the heap delete.
    for bad in (1, "false", 0, None):
        try:
            TempString("heap-ptr", 7, bad)
        except ValueError:
            pass
        else:
            raise AssertionError("inexact inline accepted: %r" % (bad,))
    check("exact inline forms still construct",
          TempString("p", 7, True).inline is True
          and TempString("p", 7, False).inline is False)

    # A duck-typed temp from setup2 must not steer disposal.
    class DuckTemp:
        pointer = "heap-ptr"
        capacity = 7
        inline = 1

    calls = []
    try:
        chain_walk(bytearray(16), source_with(chain([9])), SENTINEL,
                   lambda a, s: "v", lambda a, s: DuckTemp(),
                   lambda d, n, t: calls.append("virtual"), [])
    except ValueError:
        pass
    else:
        raise AssertionError("duck-typed temp accepted")
    check("virtual not called on duck temp", calls == [])

    # Missing documented fields refuse with ValueError, not a raw
    # KeyError; a missing head refuses before any setup call.
    for bad_source in ({}, {"field_0x418": 0},
                       {"field_0x418": 1, "field_0x420": 0,
                        "field_0x330": "x"},
                       {"field_0x418": 1, "field_0x420": 0,
                        "head": chain([9])}):
        calls = []
        events = []
        try:
            chain_walk(bytearray(16), bad_source, SENTINEL,
                       lambda a, s: calls.append("setup1"),
                       lambda a, s: calls.append("setup2"),
                       lambda d, n, t: calls.append("virtual"),
                       events)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "missing-field source accepted: %r" % (bad_source,))
        check("no setup ran on missing field %r" % (bad_source,),
              calls == [] and events == [])


def main():
    native_width_exactness()
    malformed_shapes_refused_before_mutation()
    temp_inline_and_missing_fields_refused()
    check("sentinel address constant", SENTINEL_ADDRESS == 0x64ED1B8)
    check("max nodes constant", MAX_NODES == 5)

    # 1. Both-zero gate: destination zeroed except bytes 6-7,
    # no calls of any kind.
    dest = bytearray(b"\xaa" * 16)
    result, events, calls = run(dest, source_with(chain([1]), 0, 0))
    check("zero gate returns", result == "returned")
    check("zero gate events",
          events == ["zero path: destination bytes 0-5, 8-15 zeroed"])
    check("zero gate makes no calls", calls == [])
    check("zero gate bytes",
          dest == bytearray(b"\x00" * 6 + b"\xaa\xaa" + b"\x00" * 8))

    # 2. Either gate field non-zero proceeds (both variants).
    for f418, f420 in ((1, 0), (0, 9)):
        _r, events, calls = run(bytearray(16),
                                source_with(chain([9]), f418, f420))
        check("gate variant proceeds", events[0] == "setup1 called (0x60a1500)")
        check("gate variant setup order",
              calls[0] == ("setup1", "field-330", True)
              and calls[1] == ("setup2", "temp-slot", "setup1-value"))

    # 3. First node differing from the sentinel wins at once.
    _r, events, calls = run(bytearray(16),
                            source_with(chain([9, SENTINEL, SENTINEL])))
    check("first differing wins",
          calls[-1] == ("virtual", "n0", "heap-ptr"))
    check("first differing events tail",
          events[-2] == "virtual called on node n0 (vtable slot 0x118)")

    # 4. Equal prefix, then a differing node at each position.
    for pos in (1, 2, 3):
        slots = [SENTINEL] * pos + [7] + [SENTINEL] * (4 - pos)
        _r, events, calls = run(bytearray(16), source_with(chain(slots)))
        check("differing at %d wins" % pos,
              calls[-1] == ("virtual", "n%d" % pos, "heap-ptr"))

    # 5. All five slots equal: the fifth node is called anyway.
    _r, events, calls = run(
        bytearray(16), source_with(chain([SENTINEL] * 5)))
    check("fifth node unconditional",
          calls[-1] == ("virtual", "n4", "heap-ptr"))

    # 6. Heap temp: delete size is (capacity + 1) & MASK64 (0x5d51f79 lea 0x1(%rax),%rsi); inline: no free.
    _r, events, _c = run(bytearray(16), source_with(chain([3])))
    check("heap delete size", events[-1] == "delete temp pointer size 8")

    # Capacity == MASK64 wraps to delete size 0 via 64-bit lea 0x1(%rax),%rsi.
    events_wrap = []
    chain_walk(bytearray(16), source_with(chain([3])), SENTINEL,
               lambda a, s: "v",
               lambda slot, value: TempString("heap-ptr", m.MASK64, False),
               lambda d, n, t: None, events_wrap)
    check("heap delete size wraps at 64 bits",
          events_wrap[-1] == "delete temp pointer size 0")

    def run_inline(dest, source):
        events = []

        def setup2_inline(slot, value):
            return TempString("temp+0x10", 99, True)

        chain_walk(dest, source, SENTINEL,
                   lambda a, s: "v", setup2_inline,
                   lambda d, n, t: None, events)
        return events

    events = run_inline(bytearray(16), source_with(chain([3])))
    check("inline temp no free", events[-1] == "temp inline: no free")

    # 7. Input guards: null source, null head, and a chain that
    # runs out before diverging all raise, before disposal.
    for bad in (None, source_with(None)):
        try:
            run(bytearray(16), bad)
            check("guard raises", False)
        except ValueError:
            check("guard raises", True)
    try:
        run(bytearray(16), source_with(chain([SENTINEL, SENTINEL])))
        check("short chain raises", False)
    except ValueError:
        check("short chain raises", True)

    # 8. Gate fields and vtable slots are qwords: values that
    # truncate to the compared qword take the binary's arm.
    dest = bytearray(b"\xaa" * 16)
    _r, events, calls = run(dest, source_with(chain([9]), 2 ** 64, 0))
    check("gate qword wrap zero path", calls == []
          and events == ["zero path: destination bytes 0-5, 8-15 zeroed"])
    _r, _e, calls = run(bytearray(16),
                        source_with(chain([SENTINEL + 2 ** 64, 7])))
    check("slot qword wrap equals sentinel",
          calls[-1] == ("virtual", "n1", "heap-ptr"))

    # 9. A throwing virtual call still disposes the temp: the
    # landing pad runs _M_dispose and resumes unwinding, for both
    # the heap and inline temp forms.
    for inline, tail in ((False, "delete temp pointer size 8"),
                         (True, "temp inline: no free")):
        events = []

        def setup2_form(slot, value, inline=inline):
            return TempString("ptr", 7, inline)

        def virtual_throws(dst, node, temp):
            raise RuntimeError("virtual threw")

        try:
            chain_walk(bytearray(16), source_with(chain([3])), SENTINEL,
                       lambda a, s: "v", setup2_form,
                       virtual_throws, events)
            check("virtual throw propagates", False)
        except RuntimeError:
            check("virtual throw propagates", True)
        check("virtual throw disposes temp", events[-1] == tail)

    # 10. Exact source key set: an extra key beside the
    # documented shape refuses before the zero path zeroes the
    # destination or appends an event; a dict subclass refuses too.
    for bad_source in (dict(source_with(None, f418=0, f420=0), extra=1),
                       ):
        dest = bytearray(b"\x01" * 16)
        events = []
        try:
            chain_walk(dest, bad_source, SENTINEL,
                       lambda a, s: "v",
                       lambda slot, value: TempString("p", 7, True),
                       lambda dst, node, temp: None, events)
            check("source extra key refused", False)
        except ValueError:
            check("source extra key refused",
                  dest == bytearray(b"\x01" * 16) and events == [])

    class LyingDict(dict):
        pass

    try:
        chain_walk(bytearray(16),
                   LyingDict(source_with(None, f418=0, f420=0)),
                   SENTINEL, lambda a, s: "v",
                   lambda slot, value: TempString("p", 7, True),
                   lambda dst, node, temp: None, [])
        check("source dict subclass refused", False)
    except ValueError:
        check("source dict subclass refused", True)

    # Tampered layout/bound/width constants refused
    # (0245): MAX_NODES=0 returned with no virtual call
    # and MAX_NODES=1 called the first node
    # unconditionally; MASK64=255 masked gate field
    # 0x100 to zero and took the zero path; the offset /
    # sentinel constants still spelled the recorded
    # layout in the trace.
    _names0245 = ('GATE_OFFSETS', 'SETUP_FIELD_OFFSET',
                  'HEAD_OFFSET', 'NODE_NEXT_OFFSET',
                  'VTABLE_SLOT_OFFSET', 'SENTINEL_ADDRESS',
                  'MAX_NODES', 'MASK64')
    _saved0245 = {name: getattr(m, name) for name in _names0245}
    try:
        for _field0245 in _names0245:
            setattr(m, _field0245, 0)
            try:
                run(bytearray(b"\xaa" * 16),
                    source_with(chain([0x9999])))
            except ValueError as _exc0245:
                check("tampered %s refused 0245" % _field0245,
                      "not the pinned value" in str(_exc0245))
            else:
                check("tampered %s refused 0245" % _field0245, False)
            finally:
                setattr(m, _field0245, _saved0245[_field0245])
    finally:
        for _name0245, _value0245 in _saved0245.items():
            setattr(m, _name0245, _value0245)
    _dest0245 = bytearray(b"\xaa" * 16)
    _result0245, _events0245, _calls0245 = run(
        _dest0245, source_with(chain([0x9999])))
    check("intact walk virtual call 0245",
          _result0245 == "returned"
          and any("virtual called on node n0" in e
                  for e in _events0245))

    print("%d checks pass" % len(CHECKS))



def test_deleted_module_fields_refused():
    def walk():
        return m.chain_walk(
            bytearray(16), source_with(chain([SENTINEL])), SENTINEL,
            lambda a, s: "v",
            lambda a, s: m.TempString("p", 7, False),
            lambda d, n, t: None, [])
    cases = [
        ("MASK64", lambda: m.TempString("p", 7, False)),
        ("_exact", lambda: m.TempString("p", 7, False)),
        ("MAX_NODES", walk),
        ("TempString", walk),
    ]
    for field, call in cases:
        saved = getattr(m, field)
        delattr(m, field)
        try:
            try:
                call()
            except ValueError as exc:
                assert "missing field" in str(exc), (field, exc)
            else:
                raise AssertionError("deleted field accepted: %s" % field)
        finally:
            setattr(m, field, saved)


if __name__ == "__main__":
    main()
