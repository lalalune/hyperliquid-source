"""Tests for tools/guard_exchange_c700_115.py (node #115 guard
value-exchange chain 0x607c700/0x607c720 with core 0x607c3b0,
exchange 0x6078810 and gated getter 0x6078650).

Run with pytest, or directly: ``python3 tests/test_guard_exchange_c700_115.py``
prints ALL TESTS PASSED when every check passes.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from guard_exchange_c700_115 import (acquire, exchange, gated_object,
                                     guard_exchange, release)

PACKET_DIR = Path(__file__).resolve().parents[1] / "research" / \
    "work-items" / "RE-001-guard-exchange-c700-115"

GATE = 0x500000000  # any nonzero qword: only its zero-ness is tested


def make_state(gate=GATE, flag=1, field30=0xAAAA, with_object=True):
    obj = {"flag": flag, "field30": field30} if with_object else None
    return {"gate": gate, "object": obj}


def make_slot(value=0xFFFFFFFF):
    return {"value": value}


def test_round_trip_open_gates():
    state = make_state()
    slot = make_slot()
    acquire(state, slot, 9)
    assert state["object"]["field30"] == 9
    assert slot["value"] == 0xAAAA
    returned = release(state, slot)
    assert returned == 9
    assert state["object"]["field30"] == 0xAAAA
    # the release does not write the slot
    assert slot["value"] == 0xAAAA


def test_gate_qword_closed():
    state = make_state(gate=0)
    slot = make_slot()
    acquire(state, slot, 9)
    assert slot["value"] == 0
    assert state["object"]["field30"] == 0xAAAA
    assert release(state, slot) == 0
    assert state["object"]["field30"] == 0xAAAA
    assert guard_exchange(state, 7) == 0


def test_object_slot_closed():
    state = make_state(with_object=False)
    slot = make_slot()
    acquire(state, slot, 9)
    assert slot["value"] == 0
    assert gated_object(state) is None
    assert exchange(state, 3) == 0
    assert release(state, slot) == 0


def test_flag_byte_closed():
    state = make_state(flag=0)
    slot = make_slot()
    assert gated_object(state) is None
    acquire(state, slot, 9)
    assert slot["value"] == 0
    assert state["object"]["field30"] == 0xAAAA
    assert release(state, slot) == 0
    assert state["object"]["field30"] == 0xAAAA


def test_nested_lifo():
    state = make_state(field30=100)
    slot1, slot2 = make_slot(), make_slot()
    acquire(state, slot1, 9)
    assert (slot1["value"], state["object"]["field30"]) == (100, 9)
    acquire(state, slot2, 5)
    assert (slot2["value"], state["object"]["field30"]) == (9, 5)
    assert release(state, slot2) == 5
    assert state["object"]["field30"] == 9
    assert release(state, slot1) == 9
    assert state["object"]["field30"] == 100


def test_sequential_exchanges():
    state = make_state(field30=7)
    assert guard_exchange(state, 1) == 7
    assert state["object"]["field30"] == 1
    assert guard_exchange(state, 2) == 1
    assert state["object"]["field30"] == 2
    assert exchange(state, 0xFFFFFFFF) == 2
    assert state["object"]["field30"] == 0xFFFFFFFF


def test_getter_open_returns_object():
    state = make_state()
    assert gated_object(state) is state["object"]


def test_native_width_reads():
    # Exchanged value is a dword: 2**32 + 9 swaps in 9, -1 is all-ones.
    state = make_state()
    assert guard_exchange(state, (1 << 32) + 9) == 0xAAAA
    assert state["object"]["field30"] == 9
    assert guard_exchange(state, -1) == 9
    assert state["object"]["field30"] == 0xFFFFFFFF
    # field30 is a dword: a raw wider value returns its low dword.
    state = make_state(field30=(1 << 32) + 0xAAAA)
    assert guard_exchange(state, 9) == 0xAAAA
    # Flag is a byte: 256 reads as 0 (closed), 257 as 1 (open).
    assert gated_object(make_state(flag=256)) is None
    assert gated_object(make_state(flag=257)) is not None
    # Gate is a qword: 2**64 reads as 0 (closed), 2**64 + 1 is open.
    state = make_state(gate=1 << 64)
    assert guard_exchange(state, 9) == 0
    assert state["object"]["field30"] == 0xAAAA
    state = make_state(gate=(1 << 64) + 1)
    assert guard_exchange(state, 9) == 0xAAAA
    # Slot is 4 bytes: release exchanges its low dword.
    state = make_state(field30=7)
    assert release(state, make_slot((1 << 32) + 5)) == 7
    assert state["object"]["field30"] == 5


def test_unread_value_and_exact_ints():
    # Gate closed / no object / flag closed: the value dword is
    # never read, so a malformed value cannot crash the call and
    # nothing is written.
    for state in (make_state(gate=0), make_state(with_object=False),
                  make_state(flag=0)):
        assert guard_exchange(state, None) == 0
        slot = make_slot()
        acquire(state, slot, 1.5)
        assert slot["value"] == 0
    # exchange itself is gated only by the object/flag, not the gate.
    assert exchange(make_state(with_object=False), "x") == 0
    assert exchange(make_state(flag=0), "x") == 0
    # Slot value likewise unread on release when the gate is closed.
    assert release(make_state(gate=0), {"value": None}) == 0
    # Read fields are exact integers: bool/float/str refused with
    # ValueError, and a refused exchange writes nothing.
    for bad in (True, 1.0, "9", None):
        state = make_state()
        try:
            guard_exchange(state, bad)
        except ValueError:
            pass
        else:
            raise AssertionError("value %r not refused" % (bad,))
        assert state["object"]["field30"] == 0xAAAA
    for make in (lambda: gated_object(make_state(flag=True)),
                 lambda: guard_exchange(make_state(gate=True), 9),
                 lambda: guard_exchange(make_state(field30=1.0), 9)):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("malformed field not refused")


def test_int_subclass_fields_refused():
    # Read fields are exact integers: an int subclass is refused
    # like bool, including one whose __and__ would corrupt the
    # native-width mask (a nonzero gate reading as closed, a
    # swapped dword stored as 0). A refused exchange writes
    # nothing, and subclass values on unread arms stay unread.
    class SubInt(int):
        pass

    class EvilAnd(int):
        def __and__(self, mask):
            return 0

    for bad in (SubInt(9), EvilAnd(9)):
        state = make_state()
        try:
            guard_exchange(state, bad)
        except ValueError:
            pass
        else:
            raise AssertionError("value %r not refused" % (bad,))
        assert state["object"]["field30"] == 0xAAAA
    for make in (
            lambda: guard_exchange(make_state(gate=SubInt(GATE)), 9),
            lambda: guard_exchange(make_state(gate=EvilAnd(GATE)), 9),
            lambda: gated_object(make_state(flag=SubInt(1))),
            lambda: gated_object(make_state(flag=EvilAnd(1))),
            lambda: guard_exchange(
                make_state(field30=SubInt(0xAAAA)), 9),
            lambda: guard_exchange(
                make_state(field30=EvilAnd(0xAAAA)), 9),
            lambda: release(make_state(), {"value": SubInt(5)}),
            lambda: release(make_state(), {"value": EvilAnd(5)})):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("subclass field not refused")
    assert guard_exchange(make_state(gate=0), SubInt(9)) == 0
    assert exchange(make_state(with_object=False), SubInt(9)) == 0
    assert release(make_state(gate=0), {"value": SubInt(5)}) == 0


def test_records():
    records = json.loads((PACKET_DIR / "records.json").read_text())
    assert records["task_id"] == "RE-001"
    assert records["artifact_sha256"] == \
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    assert [w["name"] for w in records["windows"]] == \
        ["acquire", "release", "core", "exchange", "getter"]
    assert len(records["caller_records"]) == 40
    census = records["census"]
    assert len(census["0x607c700"]["direct_calls"]) == 11
    assert len(census["0x607c720"]["direct_calls"]) == 22
    assert census["0x607c3b0"]["direct_calls"] == \
        ["0x607c70a", "0x607c72a"]
    assert census["0x6078810"]["direct_calls"] == []
    assert census["0x6078810"]["tail_jumps"] == ["0x607c3d2"]
    assert len(census["0x6078650"]["direct_calls"]) == 8
    for entry in census.values():
        assert entry["qword_hits"] == []
        assert entry["relative_addend_hits"] == []


def test_null_qword_object_slot_closed():
    # The object slot mirrors the qword at thread-pointer - 0x38:
    # a plain 0 (or 2**64 wrapping to it) is the null slot the
    # getter returns None for, exactly like None, so the exchange
    # returns 0 and never reads the value dword.
    for null_qword in (0, 2 ** 64):
        state = {"gate": GATE, "object": null_qword}
        assert gated_object(state) is None
        assert exchange(state, "x") == 0
        slot = make_slot()
        acquire(state, slot, 9)
        assert slot["value"] == 0


def test_exact_state_object_slot_dicts():
    # Lying dict subclasses could spell the gate/object/flag or
    # swallow the field30/slot stores; all refuse, and a lying
    # slot refuses before the exchange touches field30.
    class Lying(dict):
        def __getitem__(self, key):
            return {"gate": GATE, "object": {"flag": 1,
                    "field30": 0xAAAA}, "flag": 1,
                    "field30": 0xAAAA, "value": 9}[key]
        def __setitem__(self, key, value):
            pass
    for fn in (lambda: gated_object(Lying()),
               lambda: guard_exchange(Lying(), 9),
               lambda: exchange({"gate": GATE, "object": Lying()}, 9),
               lambda: acquire(make_state(), Lying(), 9),
               lambda: release(make_state(), Lying())):
        try:
            fn()
            raise AssertionError("lying dict did not raise")
        except ValueError:
            pass
    state = make_state()
    try:
        acquire(state, Lying(), 9)
        raise AssertionError("lying slot did not raise")
    except ValueError:
        pass
    assert state["object"]["field30"] == 0xAAAA


def test_documented_key_sets_exact():
    # A foreign key beside the documented state/object/slot
    # shape (or a str-subclass field spelling) refuses
    # instead of exchanging over a record that is not the
    # modelled one, and a refused acquire leaves field30
    # untouched.
    class Key(str):
        pass

    state = make_state()
    for fn in (lambda: gated_object(dict(make_state(), extra=1)),
               lambda: guard_exchange(dict(make_state(), extra=1), 9),
               lambda: exchange(
                   {"gate": GATE,
                    "object": {"flag": 1, "field30": 0xAAAA,
                               "extra": 1}}, 9),
               lambda: exchange(
                   {"gate": GATE,
                    "object": {Key("flag"): 1, "field30": 0xAAAA}}, 9),
               lambda: acquire(state, {"value": 1, "extra": 2}, 9),
               lambda: release(make_state(), {"value": 1, "extra": 2})):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("foreign key accepted")
    assert state["object"]["field30"] == 0xAAAA
    # Unread arms stay unread: a closed gate never reads the
    # object record, however it is spelled.
    assert guard_exchange({"gate": 0, "object": {"extra": 1}}, 9) == 0


def test_missing_read_fields_refuse():
    # A field the taken arm reads but the record lacks refuses
    # with ValueError like every other malformed shape here,
    # not a raw KeyError, and a refused exchange writes nothing.
    for fn in (lambda: gated_object({"gate": GATE}),
               lambda: guard_exchange({"object": None}, 9),
               lambda: gated_object(
                   {"gate": GATE, "object": {"field30": 1}}),
               lambda: exchange(
                   {"gate": GATE, "object": {"flag": 1}}, 9),
               lambda: release(make_state(), {})):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("missing read field accepted")
    # Unread arms stay unread: a closed gate never reads the
    # slot value, so a missing one returns 0 exactly like a
    # malformed one; a closed flag never reads field30; the
    # getter never reads the gate.
    assert release(make_state(gate=0), {}) == 0
    assert exchange({"gate": GATE, "object": {"flag": 0}}, 9) == 0
    assert gated_object({"object": None}) is None


TESTS = [
    test_round_trip_open_gates,
    test_gate_qword_closed,
    test_object_slot_closed,
    test_null_qword_object_slot_closed,
    test_flag_byte_closed,
    test_nested_lifo,
    test_sequential_exchanges,
    test_getter_open_returns_object,
    test_native_width_reads,
    test_unread_value_and_exact_ints,
    test_int_subclass_fields_refused,
    test_records,
    test_exact_state_object_slot_dicts,
    test_documented_key_sets_exact,
    test_missing_read_fields_refuse,
]


def main():
    for fn in TESTS:
        fn()
    print("ALL TESTS PASSED (%d tests)" % len(TESTS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
