#!/usr/bin/env python3
"""Tests for tools/chain_reset_dispatch_4dc00_115.py.

Every expectation is grounded in the 0x5d4dc00..0x5d4dd50
disassembly in research/work-items/RE-001-chain-reset-dispatch-4dc00-115/main.txt.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools import chain_reset_dispatch_4dc00_115 as tool0245
from tools.chain_reset_dispatch_4dc00_115 import (
    ChainNode,
    ChainString,
    FourthStruct,
    LookupResult,
    ModelError,
    ProduceResult,
    run,
)


def harness(lookup_result):
    calls = []

    def lookup(third):
        return lookup_result

    def dispose(field18):
        calls.append(("dispose-callee", field18))

    def produce(second):
        return ProduceResult("target-8d8")

    def acquire(arg):
        calls.append(("acquire-callee", arg))

    def dispatch(target, lookup_value, third, fourth):
        calls.append(("dispatch-callee", target, lookup_value, third, fourth))
        return 42

    def release(arg):
        calls.append(("release-callee", arg))

    return calls, lookup, dispose, produce, acquire, dispatch, release


def check(name, condition):
    if not condition:
        raise AssertionError(name)
    print("ok: %s" % name)


def test_empty_chain_flag_zero():
    calls, lookup, dispose, produce, acquire, dispatch, release = harness(
        LookupResult(0, 7))
    fourth = FourthStruct(None)
    value, trace = run(0x1000, "second", "third", fourth,
                       lookup, dispose, produce, acquire, dispatch, release)
    check("empty chain returns dispatch value", value == 42)
    check("empty chain reset field10", fourth.field10 == 0)
    check("empty chain reset field18", fourth.field18 == "struct+0x08")
    check("empty chain reset field20", fourth.field20 == "struct+0x08")
    check("empty chain reset field28", fourth.field28 == 0)
    kinds = [entry[0] for entry in trace]
    check("empty chain trace order",
          kinds == ["lookup", "reset", "produce", "acquire", "dispatch", "release"])
    check("acquire argument is base + 0x700",
          ("acquire", 0x1700) in trace and ("release", 0x1700) in trace)
    dispatch_entry = [e for e in trace if e[0] == "dispatch"][0]
    check("dispatch argument list",
          dispatch_entry[1] == "target-8d8"
          and dispatch_entry[3] == "third"
          and dispatch_entry[4] is fourth)


def test_chain_teardown_order_and_sso():
    heap40 = ChainString("ptr40", 10, inline=False)
    inline20 = ChainString("ptr20", 3, inline=True)
    node2 = ChainNode(None, "f18-b", ChainString("p", 0, inline=True),
                      ChainString("q", 0, inline=True))
    node1 = ChainNode(node2, "f18-a", heap40, inline20)
    calls, lookup, dispose, produce, acquire, dispatch, release = harness(
        LookupResult(5, 1))
    fourth = FourthStruct(node1)
    value, trace = run(0x2000, "second", "third", fourth,
                       lookup, dispose, produce, acquire, dispatch, release)
    check("flag-nonzero returns dispatch value", value == 42)
    kinds = [entry[0] for entry in trace]
    check("flag-nonzero has no acquire or release",
          "acquire" not in kinds and "release" not in kinds)
    check("chain teardown order",
          kinds == ["lookup", "dispose", "delete", "delete-node",
                    "dispose", "delete-node", "reset", "produce", "dispatch"])
    check("heap string deletes with capacity + 1",
          ("delete", "ptr40", 11) in trace)
    check("inline string frees nothing",
          not any(e[0] == "delete" and e[1] == "ptr20" for e in trace))
    check("node deleted with size 0x60",
          ("delete-node", node1, 0x60) in trace
          and ("delete-node", node2, 0x60) in trace)
    check("next captured before deletion: node2 still visited",
          ("dispose", "f18-b") in trace)


def test_second_string_heap_and_both_strings():
    node = ChainNode(None, "f", ChainString("a", 4, inline=False),
                     ChainString("b", 9, inline=False))
    _calls, lookup, dispose, produce, acquire, dispatch, release = harness(
        LookupResult(0, 2))
    fourth = FourthStruct(node)
    _value, trace = run(0x1000, "second", "third", fourth,
                        lookup, dispose, produce, acquire, dispatch, release)
    deletes = [e for e in trace if e[0] == "delete"]
    check("both strings disposed, +0x40 string first",
          deletes == [("delete", "a", 5), ("delete", "b", 10)])


def test_null_lookup_returns_zero_after_effects():
    _calls, lookup, dispose, produce, acquire, dispatch, release = harness(None)
    node = ChainNode(None, "f", ChainString("a", 0, inline=True),
                     ChainString("b", 0, inline=True))
    fourth = FourthStruct(node)
    value, trace = run(0x1000, "second", "third", fourth,
                       lookup, dispose, produce, acquire, dispatch, release)
    check("null lookup returns 0", value == 0)
    kinds = [entry[0] for entry in trace]
    check("null lookup still tears down, resets and produces",
          kinds == ["lookup", "dispose", "delete-node", "reset", "produce"])
    check("null lookup never dispatches", "dispatch" not in kinds)


def test_zero_field28_returns_zero():
    _calls, lookup, dispose, produce, acquire, dispatch, release = harness(
        LookupResult(0, 0))
    fourth = FourthStruct(None)
    value, trace = run(0x1000, "second", "third", fourth,
                       lookup, dispose, produce, acquire, dispatch, release)
    check("zero +0x28 returns 0", value == 0)
    check("zero +0x28 never dispatches",
          "dispatch" not in [e[0] for e in trace])


def test_flag_zero_vs_nonzero_first_byte_only():
    for first_byte, want_acquire in ((0, True), (1, False), (255, False)):
        _calls, lookup, dispose, produce, acquire, dispatch, release = harness(
            LookupResult(first_byte, 3))
        fourth = FourthStruct(None)
        value, trace = run(0x1000, "second", "third", fourth,
                           lookup, dispose, produce, acquire, dispatch, release)
        kinds = [e[0] for e in trace]
        check("first byte %d acquire presence" % first_byte,
              ("acquire" in kinds) == want_acquire)
        check("first byte %d returns dispatch value" % first_byte, value == 42)


def test_first_byte_and_field28_read_at_native_width():
    # first_byte is one byte: 0x100 has low byte 0, so the
    # acquire/release pair runs; 0x101 has low byte 1, so it does not.
    for first_byte, want_acquire in ((0x100, True), (0x101, False)):
        _calls, lookup, dispose, produce, acquire, dispatch, release = harness(
            LookupResult(first_byte, 3))
        value, trace = run(0x1000, "second", "third", FourthStruct(None),
                           lookup, dispose, produce, acquire, dispatch, release)
        kinds = [entry[0] for entry in trace]
        check("first byte %#x acquire presence" % first_byte,
              ("acquire" in kinds) == want_acquire)
        check("first byte %#x returns dispatch value" % first_byte, value == 42)
    # field28 is the +0x28 qword: 2**64 wraps to the zero qword, so
    # the routine returns 0 without dispatching.
    _calls, lookup, dispose, produce, acquire, dispatch, release = harness(
        LookupResult(0, 1 << 64))
    value, trace = run(0x1000, "second", "third", FourthStruct(None),
                       lookup, dispose, produce, acquire, dispatch, release)
    check("field28 2**64 returns 0", value == 0)
    check("field28 2**64 never dispatches",
          "dispatch" not in [e[0] for e in trace])


def test_null_inputs_raise():
    _calls, lookup, dispose, produce, acquire, dispatch, release = harness(
        LookupResult(0, 1))
    try:
        run(0x1000, None, "third", FourthStruct(None),
            lookup, dispose, produce, acquire, dispatch, release)
    except ModelError:
        pass
    else:
        raise AssertionError("null second object must raise")
    try:
        run(0x1000, "second", "third", None,
            lookup, dispose, produce, acquire, dispatch, release)
    except ModelError:
        pass
    else:
        raise AssertionError("null fourth struct must raise")
    # A null first object must raise ModelError before any side
    # effect: the chain is torn down and the struct reset before the
    # acquire address (first_object + 0x700) is formed, so a late
    # TypeError would leave the model half-destroyed.
    node = ChainNode(None, "f", ChainString("a", 0, inline=True),
                     ChainString("b", 0, inline=True))
    fourth = FourthStruct(node)
    calls, lookup, dispose, produce, acquire, dispatch, release = harness(
        LookupResult(0, 1))
    try:
        run(None, "second", "third", fourth,
            lookup, dispose, produce, acquire, dispatch, release)
    except ModelError:
        pass
    else:
        raise AssertionError("null first object must raise ModelError")
    check("null first object leaves chain and struct untouched",
          fourth.head is node and fourth.field10 is None and not calls)
    print("ok: null inputs raise")


def test_teardown_reloads_link_and_clears_head_before_produce():
    heap = ChainString("heap", (1 << 64) - 1, inline=False)
    inline = ChainString("inline", 0, inline=True)
    next_node = ChainNode(None, "second", inline, inline)
    head = ChainNode(None, "first", heap, inline)
    fourth = FourthStruct(head)
    seen = []

    def dispose(argument):
        seen.append(argument)
        if argument == "first":
            head.field18 = "changed"
            head.next_node = next_node

    def produce(_second):
        check("produce sees cleared head", fourth.head is None and fourth.field10 == 0)
        return ProduceResult(1)

    _, lookup, _, _, acquire, dispatch, release = harness(None)
    args = (0x1000, "obj", 7, fourth, lookup, dispose, produce, acquire, dispatch, release)
    _, trace = run(*args)
    check("link read after dispose", seen == ["first", "second"])
    check("original argument recorded", trace[1] == ("dispose", "first"))
    check("LEA wraps string capacity", ("delete", "heap", 0) in trace)
    _, again = run(*args)
    check("second reset does not dispose again",
          seen == ["first", "second"] and [r[0] for r in again] == ["lookup", "reset", "produce"])


def test_dispose_swapped_cycle_refused():
    # The link is re-read after dispose, so dispose can close a
    # cycle the pre-lookup validation walk never saw: the walk
    # must refuse the already-torn-down node instead of disposing
    # and deleting it again forever.
    inline = ChainString("i", 0, inline=True)
    head = ChainNode(None, "first", inline, inline)
    fourth = FourthStruct(head)
    seen = []

    def dispose(argument):
        seen.append(argument)
        head.next_node = head

    _, lookup, _, produce, acquire, dispatch, release = harness(None)
    try:
        run(0x1000, "obj", 7, fourth, lookup, dispose, produce,
            acquire, dispatch, release)
    except ModelError:
        pass
    else:
        raise AssertionError("dispose-swapped cycle accepted")
    check("cycle node disposed exactly once", seen == ["first"])
    print("ok: dispose-swapped cycle refused")


def test_saved_address_and_return_register_widths():
    for flag in (0, 1):
        calls, lookup, dispose, produce, acquire, _, release = harness(LookupResult(flag, 1))
        result = (1 << 32) + 9
        value, _ = run((1 << 64) - 0x6ff, "obj", 8, FourthStruct(None),
                       lookup, dispose, produce, acquire, lambda *args: result, release)
        if flag == 0:
            check("acquire and release share wrapped address",
                  calls == [("acquire-callee", 1), ("release-callee", 1)])
            check("saved EAX across release", value == 9)
        else:
            check("tail dispatch forwards result", value == result and not calls)



def test_native_width_exactness():
    # A bool/float capacity spelling is refused before lookup or
    # dispose runs; an inline string's capacity slot stays unread.
    for bad in (True, 1.0):
        calls, lookup, dispose, produce, acquire, dispatch, release = \
            harness(LookupResult(0, 7))
        node = ChainNode(None, "f", ChainString("p", bad, inline=False),
                         ChainString("i", bad, inline=True))
        try:
            run(0x1000, "obj", 7, FourthStruct(node), lookup, dispose,
                produce, acquire, dispatch, release)
        except ModelError:
            pass
        else:
            raise AssertionError("capacity spelling accepted: %r" % (bad,))
        check("refused capacity runs no callee", calls == [])
    # field28/first_byte bool spellings refuse instead of aliasing 1,
    # and dispatch never runs on the refused field28.
    for result in (LookupResult(0, True), LookupResult(True, 7),
                   LookupResult(0.0, 7)):
        calls, lookup, dispose, produce, acquire, dispatch, release = \
            harness(result)
        try:
            run(0x1000, "obj", 7, FourthStruct(None), lookup, dispose,
                produce, acquire, dispatch, release)
        except ModelError:
            pass
        else:
            raise AssertionError("lookup spelling accepted: %r" % (result,))
        check("refused lookup field never dispatches",
              not any(c[0] == "dispatch-callee" for c in calls))
    # The acquired path's saved EAX is an exact dword.
    calls, lookup, dispose, produce, acquire, dispatch, release = \
        harness(LookupResult(0, 7))
    try:
        run(0x1000, "obj", 7, FourthStruct(None), lookup, dispose,
            produce, acquire, lambda *args: True, release)
    except ModelError:
        pass
    else:
        raise AssertionError("bool dispatch return accepted")


def test_dispatch_exception_still_releases():
    # The acquire/release pair wraps the dispatch on the
    # first-byte-zero path: a dispatch callee that raises must
    # still see the matching release, with the same argument.
    calls, lookup, dispose, produce, acquire, _dispatch, release = \
        harness(LookupResult(0, 7))

    def dispatch(target, lookup_value, third, fourth):
        calls.append(("dispatch-callee", target))
        raise RuntimeError("dispatch failed")

    try:
        run(0x1000, "obj", 7, FourthStruct(None),
            lookup, dispose, produce, acquire, dispatch, release)
    except RuntimeError:
        pass
    else:
        raise AssertionError("dispatch exception swallowed")
    check("release runs when dispatch raises",
          calls == [("acquire-callee", 0x1700),
                    ("dispatch-callee", "target-8d8"),
                    ("release-callee", 0x1700)])




def test_exact_shapes_and_callable_callees():
    class SubFourth(FourthStruct):
        pass

    class SubNode(ChainNode):
        pass

    class SubString(ChainString):
        pass

    class Duck:
        head = None

    def expect(fn, label):
        try:
            fn()
        except ModelError:
            return
        raise AssertionError(label)

    inline = ChainString("i", 0, inline=True)
    for fourth, label in (
            (SubFourth(None), "fourth-struct subclass accepted"),
            (Duck(), "duck fourth struct accepted"),
            (FourthStruct(SubNode(None, "f", inline, inline)),
             "chain-node subclass accepted"),
            (FourthStruct(ChainNode(
                None, "f", SubString("a", 0, inline=True), inline)),
             "chain-string subclass accepted")):
        calls, lookup, dispose, produce, acquire, dispatch, release = \
            harness(LookupResult(0, 7))
        expect(lambda fourth=fourth: run(
            0x1000, "obj", 7, fourth, lookup, dispose, produce,
            acquire, dispatch, release), label)
        check(label + " runs no callee", calls == [])
    # Non-callable always-run callees refuse before lookup.
    for index, label in ((0, "lookup"), (1, "dispose"),
                         (2, "produce")):
        calls, lookup, dispose, produce, acquire, dispatch, release = \
            harness(LookupResult(0, 7))
        callees = [lookup, dispose, produce]
        callees[index] = "bogus"
        expect(lambda callees=callees: run(
            0x1000, "obj", 7, FourthStruct(None), callees[0],
            callees[1], callees[2], acquire, dispatch, release),
            "non-callable %s accepted" % label)
        check("non-callable %s runs no callee" % label, calls == [])
    # A duck lookup result refuses; a duck produce result and a
    # bogus dispatch stay unread on the null-lookup arm.
    calls, lookup, dispose, _produce, acquire, dispatch, release = \
        harness(Duck())
    expect(lambda: run(0x1000, "obj", 7, FourthStruct(None), lookup,
                       dispose, _produce, acquire, dispatch, release),
           "duck lookup result accepted")
    calls, lookup, dispose, _produce, acquire, dispatch, release = \
        harness(None)
    value, _trace = run(0x1000, "obj", 7, FourthStruct(None), lookup,
                        dispose, lambda second: Duck(), acquire,
                        "bogus", release)
    check("unread produce/dispatch stay unread", value == 0)
    # On the acquired arm a bogus dispatch/release refuses before
    # acquire runs, so no acquired state is taken.
    for bad_dispatch, bad_release, label in (
            ("bogus", None, "dispatch"), (None, "bogus", "release")):
        calls, lookup, dispose, produce, acquire, dispatch, release = \
            harness(LookupResult(0, 7))
        expect(lambda: run(
            0x1000, "obj", 7, FourthStruct(None), lookup, dispose,
            produce, acquire, bad_dispatch or dispatch,
            bad_release or release),
            "non-callable %s accepted" % label)
        check("non-callable %s leaves acquire uncalled" % label,
              calls == [])
    print("ok: exact shapes and callable callees")


def test_pinned_constants_refused_0245():
    # INLINE rewritten spelled the reset +0x18/+0x20
    # fields as that sentinel instead of struct+0x08;
    # MASK64=255 masked the acquire argument
    # (0x1000 + 0x700) to 0 and byte-masked delete sizes.
    saved = {name: getattr(tool0245, name)
             for name in ('INLINE', 'MASK64')}
    try:
        for field, bad in (('INLINE', 'elsewhere'),
                           ('MASK64', 255)):
            setattr(tool0245, field, bad)
            calls, lookup, dispose, produce, acquire, \
                dispatch, release = harness(LookupResult(0, 7))
            try:
                run(0x1000, "second", "third", FourthStruct(None),
                    lookup, dispose, produce, acquire,
                    dispatch, release)
            except ValueError as exc:
                check("tampered %s refused 0245" % field,
                      'not the pinned value' in str(exc))
            else:
                check("tampered %s refused 0245" % field, False)
            finally:
                setattr(tool0245, field, saved[field])
            check("tampered %s ran no callee 0245" % field,
                  calls == [])
    finally:
        for name, value in saved.items():
            setattr(tool0245, name, value)
    calls, lookup, dispose, produce, acquire, dispatch, \
        release = harness(LookupResult(0, 7))
    fourth = FourthStruct(None)
    value, trace = run(0x1000, "second", "third", fourth,
                       lookup, dispose, produce, acquire,
                       dispatch, release)
    check("intact reset sentinel 0245",
          value == 42 and fourth.field18 == "struct+0x08"
          and fourth.field20 == "struct+0x08"
          and ("acquire", 0x1700) in trace)


def main():
    test_empty_chain_flag_zero()
    test_chain_teardown_order_and_sso()
    test_second_string_heap_and_both_strings()
    test_null_lookup_returns_zero_after_effects()
    test_zero_field28_returns_zero()
    test_flag_zero_vs_nonzero_first_byte_only()
    test_first_byte_and_field28_read_at_native_width()
    test_null_inputs_raise()
    test_teardown_reloads_link_and_clears_head_before_produce()
    test_dispose_swapped_cycle_refused()
    test_saved_address_and_return_register_widths()
    test_native_width_exactness()
    test_dispatch_exception_still_releases()
    test_exact_shapes_and_callable_callees()
    test_pinned_constants_refused_0245()
    print("ALL MODEL TESTS PASSED")


if __name__ == "__main__":
    main()
