"""Tests for tools/guarded_convert_52c80_115.py.

The expectations are pinned to routine 0x5d52c80 in the
digest-verified node #115 binary: acquire with the +0x9c8
member, two-branch element selection, the 16-byte converter
at 0x5f03b40, release with the same member, and the
low-byte-replaced return value (sete writes only %al).

Address-chain convention in these tests: memory[A - 0x18] is
the element pointer P, memory[P] is the target Q, and the
predicate reads memory[Q + 0x58].
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from guarded_convert_52c80_115 import guarded_convert, predicate_value


def make_owner(first, second, end, mutex="mutex-token"):
    return {
        "mutex_0x9c8": mutex,
        "slot_0xb50": first,
        "slot_0xb58": second,
        "slot_0xb68": end,
    }


def test_first_branch_predicate_set():
    # A != [owner +0xb58]: P = memory[A - 0x18] = 0x8000;
    # Q = memory[0x8000] = 0x1000AB (low byte 0xAB); field at
    # Q +0x58 is zero, so the flag is 1 and only the low byte
    # of Q's low 32 bits changes: 0x1000AB -> 0x100001.
    memory = {0x1000 - 0x18: 0x8000, 0x8000: 0x1000AB, 0x1000AB + 0x58: 0}
    events = []
    result = guarded_convert(make_owner(0x1000, 0x2000, 0x3000), memory, events)
    assert result == 0x100001, hex(result)
    assert events == [
        ("acquire", "mutex-token"),
        ("convert", 0x8000, 0x1000AB),
        ("release", "mutex-token"),
    ]


def test_first_branch_predicate_clear_keeps_upper_bytes():
    # Field nonzero: flag 0, so the low byte becomes 0 while
    # Q's other low-32 bytes survive (no eax clearing).
    memory = {0x2000 - 0x18: 0x8100, 0x8100: 0x7F00C3, 0x7F00C3 + 0x58: 5}
    result = guarded_convert(make_owner(0x2000, 0x2001, 0x3000), memory)
    assert result == 0x7F0000, hex(result)


def test_equal_branch_uses_end_slot_chain():
    # A == [owner +0xb58]: P = memory[memory[E - 8] + 0x200
    # - 0x18] = 0x9000; Q = memory[0x9000] = 0x600077; field
    # at Q +0x58 is zero, so the result is 0x600001.
    memory = {
        0x4000 - 8: 0x5000,
        0x5000 + 0x200 - 0x18: 0x9000,
        0x9000: 0x600077,
        0x600077 + 0x58: 0,
    }
    events = []
    result = guarded_convert(make_owner(0x4000, 0x4000, 0x4000), memory, events)
    assert result == 0x600001, hex(result)
    assert events[1] == ("convert", 0x9000, 0x600077)


def test_predicate_value_direct():
    memory = {0x9000: 0x123456, 0x123456 + 0x58: 0}
    value, target = predicate_value(memory, 0x9000)
    assert target == 0x123456
    assert value == 0x123401, hex(value)
    memory[0x123456 + 0x58] = 1
    value, _ = predicate_value(memory, 0x9000)
    assert value == 0x123400, hex(value)


def test_slot_compare_at_qword_width():
    # The +0xb50/+0xb58 slots are qwords: values differing only
    # above bit 63 are equal, so the end-slot chain runs, not
    # the A - 0x18 branch.
    memory = {
        0x4000 - 8: 0x5000,
        0x5000 + 0x200 - 0x18: 0x9000,
        0x9000: 0x600077,
        0x600077 + 0x58: 0,
    }
    events = []
    result = guarded_convert(
        make_owner(0x4000 + 2 ** 64, 0x4000, 0x4000), memory, events)
    assert result == 0x600001, hex(result)
    assert events[1] == ("convert", 0x9000, 0x600077)


def test_predicate_field_read_at_qword_width():
    # The +0x58 field is a qword: 2**64 reads as 0, so the
    # sete flag is 1 and the low byte becomes 1, not 0.
    memory = {0x1000 - 0x18: 0x8000, 0x8000: 0x1000AB,
              0x1000AB + 0x58: 2 ** 64}
    result = guarded_convert(make_owner(0x1000, 0x2000, 0x3000), memory)
    assert result == 0x100001, hex(result)


def test_target_read_at_qword_width():
    # Q is a qword loaded from P: bits above bit 63 do not
    # move the +0x58 predicate read or the returned target.
    memory = {0x9000: 0x123456 + 2 ** 64, 0x123456 + 0x58: 0}
    value, target = predicate_value(memory, 0x9000)
    assert target == 0x123456, hex(target)
    assert value == 0x123401, hex(value)


def test_null_owner_raises():
    try:
        guarded_convert(None, {})
    except ValueError:
        return
    raise AssertionError("null owner must raise")


def test_unmapped_selection_raises():
    try:
        guarded_convert(make_owner(0x1000, 0x2000, 0x3000), {})
    except ValueError:
        return
    raise AssertionError("unmapped element slot must raise")


def test_unmapped_reads_stop_without_simulating_unwind():
    for memory in ({}, {0x1000 - 0x18: 0x8000, 0x8000: 0x1000AB}):
        events = []
        try:
            guarded_convert(make_owner(0x1000, 0x2000, 0x3000), memory, events)
        except ValueError:
            pass
        else:
            raise AssertionError("missing input must raise")
        assert events == [("acquire", "mutex-token")], events


def test_conversion_unwind_releases_original_member_once():
    from unittest.mock import patch
    import guarded_convert_52c80_115 as model

    failure = RuntimeError("injected unwind")
    for first, memory in ((0x1000, {0x1000 - 0x18: 0x8000}),
                          (0x2000, {0x3000 - 8: 0x5000, 0x51e8: 0x8000})):
        events = []
        owner = make_owner(first, 0x2000, 0x3000)

        def convert(mem, element):
            assert mem is memory and element == 0x8000
            owner["mutex_0x9c8"] = "replacement"
            raise failure

        with patch.object(model, "predicate_value", convert):
            try:
                guarded_convert(owner, memory, events)
            except RuntimeError as exc:
                assert exc is failure
            else:
                raise AssertionError("expected the original exception")
        assert events == [("acquire", "mutex-token"),
                          ("release", "mutex-token")], events



def test_conversion_base_exception_unwind_releases_member_once():
    # The 0x5d52cdc pad releases on every unwind: a conversion
    # raising KeyboardInterrupt/SystemExit must not leave the
    # acquire unmatched (except Exception skipped the pad).
    from unittest.mock import patch
    import guarded_convert_52c80_115 as model

    for failure in (KeyboardInterrupt(), SystemExit(3)):
        for first, memory in ((0x1000, {0x1000 - 0x18: 0x8000}),
                              (0x2000, {0x3000 - 8: 0x5000,
                                        0x51e8: 0x8000})):
            events = []
            owner = make_owner(first, 0x2000, 0x3000)

            def convert(mem, element, failure=failure, owner=owner):
                owner["mutex_0x9c8"] = "replacement"
                raise failure

            with patch.object(model, "predicate_value", convert):
                try:
                    guarded_convert(owner, memory, events)
                except BaseException as exc:
                    assert exc is failure
                else:
                    raise AssertionError("expected the original exception")
            assert events == [("acquire", "mutex-token"),
                              ("release", "mutex-token")], events


def test_owner_load_order_before_selection():
    reads = []

    class Owner(dict):
        def __getitem__(self, key):
            reads.append(key)
            return super().__getitem__(key)

    owner = Owner(make_owner(0x1000, 0x2000, 0x3000))
    memory = {0x1000 - 0x18: 0x42, 0x42: 0x5000, 0x5000 + 0x58: 0}
    assert guarded_convert(owner, memory) == 0x5001
    assert reads == ["mutex_0x9c8", "slot_0xb50", "slot_0xb68", "slot_0xb58"]


def test_converter_exception_ranges_in_node_115():
    import hashlib
    from freeze_snapshot_115 import TARGET, SHA256, read_va

    data = TARGET.read_bytes()
    import struct

    assert hashlib.sha256(data).hexdigest() == SHA256
    for fde, start, length, table in (
        (0x13d9bd4, 0x5d52c80, 0x68, 0x4083d2),
        (0x13d9c04, 0x5d52c70, 0x10, 0x4083de),
    ):
        pc, size, aug, lsda = struct.unpack("<iIBi", read_va(data, fde + 8, 13))
        assert (fde + 8 + pc, size, aug, fde + 17 + lsda) == (start, length, 4, table)
    for va, expected in (
        (0x4083d2, "ffff0108 17050000 37055c00"),  # acquire, conversion
        (0x4083de, "ffff0104 0b050000"),           # resume in cold FDE
        (0x5d52c97, "e8a49d3100 488b83500b0000 488b93680b0000 483b83580b0000"),
        (0x5d52cb3, "488b78e8 e8840e1b00 4889ef 89c3 e82a263800"),
        (0x5d52cdc, "f30f1efa 4889c3 e988ffffff"),
        (0x5d52c70, "4889ef e878263800 4889df e8d0dd6900"),
        (0x5f03b40, "f30f1efa 488b07 4883785800 0f94c0 c3"),
    ):
        raw = bytes.fromhex(expected)
        assert read_va(data, va, len(raw)) == raw, hex(va)


def test_release_is_last_even_when_flag_clear():
    memory = {0x1000 - 0x18: 0x42, 0x42: 0x5000, 0x5000 + 0x58: 9}
    events = []
    guarded_convert(make_owner(0x1000, 0x2000, 0x3000), memory, events)
    assert events[-1] == ("release", "mutex-token")
    assert events[0] == ("acquire", "mutex-token")



def test_native_width_exactness():
    # Slot/memory qwords: bool must not alias 1.
    memory = {0x1000 - 0x18: 0x42, 0x42: 0x5000, 0x5000 + 0x58: 0}
    for owner, mem in ((make_owner(True, 0x2000, 0x3000), memory),
                       (make_owner(0x1000, 0x2000, 0x3000),
                        {**memory, 0x42: True}),
                       (make_owner(0x1000, 0x2000, 0x3000),
                        {**memory, 0x5000 + 0x58: True})):
        try:
            guarded_convert(owner, mem)
        except ValueError:
            pass
        else:
            raise AssertionError("bool qword field not refused")
    try:
        predicate_value(memory, True)
    except ValueError:
        pass
    else:
        raise AssertionError("bool element pointer not refused")


def test_lying_memory_and_events_refused():
    # A dict subclass could spell the selection/predicate
    # qwords and a list subclass could swallow the
    # acquire/convert/release trace; both refuse before the
    # acquire is reported. The owner subclass load-order pin
    # above is untouched.
    class LyingMemory(dict):
        def __getitem__(self, key):
            return {0x1000 - 0x18: 0x42, 0x42: 0x5000,
                    0x5000 + 0x58: 0}[key]

    class Swallowing(list):
        def append(self, item):
            pass

    owner = make_owner(0x1000, 0x2000, 0x3000)
    memory = {0x1000 - 0x18: 0x42, 0x42: 0x5000, 0x5000 + 0x58: 0}
    for bad_memory, bad_events in ((LyingMemory(), []),
                                   (memory, Swallowing())):
        try:
            guarded_convert(owner, bad_memory, bad_events)
        except ValueError:
            pass
        else:
            raise AssertionError("lying memory/events accepted")
    try:
        predicate_value(LyingMemory(), 0x42)
    except ValueError:
        pass
    else:
        raise AssertionError("lying memory accepted by predicate")



def test_exact_memory_and_owner_keys():
    class SubStr(str):
        pass

    owner = make_owner(0x1000, 0x2000, 0x3000)
    memory = {0x1000 - 0x18: 0x4000, 0x4000: 0x5000,
              0x5000 + 0x58: 0}
    assert guarded_convert(owner, dict(memory)) is not None
    # Bool/float keys hash-equal address 1: the qword at that
    # address must not be spelled by a non-address key.
    for bad_key in (True, 1.0):
        bad_memory = dict(memory)
        bad_memory[bad_key] = 7
        for call in (lambda: predicate_value(bad_memory, 0x1000 - 0x18),
                     lambda: guarded_convert(owner, bad_memory)):
            try:
                call()
            except ValueError:
                pass
            else:
                raise AssertionError(
                    "non-exact memory key accepted: %r" % (bad_key,))
    # A str-subclass key spells the owner field by hash equality.
    for field in ("mutex_0x9c8", "slot_0xb50", "slot_0xb58",
                  "slot_0xb68"):
        bad_owner = dict(owner)
        bad_owner[SubStr(field)] = bad_owner.pop(field)
        try:
            guarded_convert(bad_owner, dict(memory))
        except KeyError:
            pass
        else:
            raise AssertionError(
                "non-exact owner key accepted: %r" % (field,))

def test_non_dict_owner_refused():
    # A list/set/tuple merely containing the field name passed
    # the exact-key scan and crashed raw with TypeError on the
    # owner subscript; a foreign mapping would spell the member
    # and slots through its own __getitem__. Non-dict owners
    # refuse with ValueError before any acquire is reported.
    # A dict subclass stays readable (load-order pin above).
    memory = {0x1000 - 0x18: 0x42, 0x42: 0x5000,
              0x5000 + 0x58: 0}
    for bad_owner in (["mutex_0x9c8"], {"mutex_0x9c8"},
                      ("mutex_0x9c8",), "mutex_0x9c8", 0x1000):
        events = []
        try:
            guarded_convert(bad_owner, dict(memory), events)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "non-dict owner accepted: %r" % (bad_owner,))
        assert events == []


def test_malformed_owner_slots_refuse_before_acquire():
    # A missing/non-exact slot qword is a malformed model
    # input: it must refuse before the acquire is reported,
    # like the lying memory/events and non-dict owner above,
    # instead of leaving an acquire trace with no release.
    memory = {0x1000 - 0x18: 0x42, 0x42: 0x5000,
              0x5000 + 0x58: 0}
    missing = make_owner(0x1000, 0x2000, 0x3000)
    del missing["slot_0xb58"]
    for bad_owner, error in (
            (make_owner(True, 0x2000, 0x3000), ValueError),
            (make_owner(0x1000, 0x2000, "0x3000"), ValueError),
            (missing, KeyError)):
        events = []
        try:
            guarded_convert(bad_owner, dict(memory), events)
        except error:
            pass
        else:
            raise AssertionError("malformed owner slot accepted")
        assert events == []
    # An owner read that raises on a slot likewise reports
    # no acquire; the read order itself is unchanged (the
    # load-order pin above still passes).
    class ExplodingOwner(dict):
        def __getitem__(self, key):
            if key == "slot_0xb68":
                raise RuntimeError("boom")
            return super().__getitem__(key)

    events = []
    try:
        guarded_convert(
            ExplodingOwner(make_owner(0x1000, 0x2000, 0x3000)),
            dict(memory), events)
    except RuntimeError:
        pass
    else:
        raise AssertionError("exploding owner read accepted")
    assert events == []
    # Control: a well-formed owner still traces acquire,
    # convert, release in order.
    events = []
    assert guarded_convert(make_owner(0x1000, 0x2000, 0x3000),
                           dict(memory), events) == 0x5001
    assert events == [("acquire", "mutex-token"),
                      ("convert", 0x42, 0x5000),
                      ("release", "mutex-token")]


if __name__ == "__main__":
    tests = [
        test_first_branch_predicate_set,
        test_first_branch_predicate_clear_keeps_upper_bytes,
        test_equal_branch_uses_end_slot_chain,
        test_predicate_value_direct,
        test_slot_compare_at_qword_width,
        test_predicate_field_read_at_qword_width,
        test_target_read_at_qword_width,
        test_null_owner_raises,
        test_unmapped_selection_raises,
        test_unmapped_reads_stop_without_simulating_unwind,
        test_conversion_unwind_releases_original_member_once,
        test_conversion_base_exception_unwind_releases_member_once,
        test_owner_load_order_before_selection,
        test_converter_exception_ranges_in_node_115,
        test_release_is_last_even_when_flag_clear,
        test_native_width_exactness,
        test_lying_memory_and_events_refused,
        test_exact_memory_and_owner_keys,
        test_non_dict_owner_refused,
        test_malformed_owner_slots_refuse_before_acquire,
    ]
    for test in tests:
        test()
        print("PASS %s" % test.__name__)
    print("%d checks passed" % len(tests))
