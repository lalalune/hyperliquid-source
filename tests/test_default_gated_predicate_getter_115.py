"""Tests for the node #115 default-gated predicate getter model.

Covers the getter's default and override arms, the masking quirk,
and the default implementation, plus packet checks on
research/work-items/RE-001-default-gated-predicate-getter-115.
Runs under plain python3 (pytest is not installed on this VM):

  python3 tests/test_default_gated_predicate_getter_115.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from default_gated_predicate_getter_115 import (  # noqa: E402
    DEFAULT_SLOT,
    default_predicate,
    predicate_getter,
)
import default_gated_predicate_getter_115 as _mod0615

PACKET_DIR = Path(__file__).resolve().parents[1] / \
    "research" / "work-items" / "RE-001-default-gated-predicate-getter-115"


def member(slot, field30=0x1000):
    return {"field950": {"slot": slot}, "field30": field30}


def test_default_arm_stores_zero_and_returns_one():
    out = [None]
    assert predicate_getter({"field788": member(DEFAULT_SLOT)}, out) == 1
    assert out[0] == 0


def test_default_predicate_returns_zero():
    assert default_predicate({"slot": DEFAULT_SLOT}, 0x1234) == 0


def test_override_zero_and_one_pass_through():
    for value in (0, 1):
        out = [None]
        seen = {}
        def override(obj, arg, value=value, seen=seen):
            seen["arg"] = arg
            return value
        assert predicate_getter(
            {"field788": member(override)}, out) == 1
        assert out[0] == value


def test_override_receives_obj_and_field30_plus_0x40():
    seen = {}
    def override(obj, arg):
        seen["obj"] = obj
        seen["arg"] = arg
        return 1
    m = member(override, field30=0x2000)
    out = [None]
    predicate_getter({"field788": m}, out)
    assert seen["obj"] is m["field950"]
    assert seen["arg"] == 0x2040


def test_override_argument_wraps_at_64_bits():
    seen = {}
    def override(obj, arg):
        seen["arg"] = arg
        return 1
    out = [None]
    predicate_getter(
        {"field788": member(override, field30=(1 << 64) - 0x20)}, out)
    assert seen["arg"] == 0x20


def test_override_return_masked_to_low_byte():
    out = [None]
    predicate_getter(
        {"field788": member(lambda obj, arg: 0x1AB)}, out)
    assert out[0] == 0xAB
    out = [None]
    predicate_getter(
        {"field788": member(lambda obj, arg: 0x100)}, out)
    assert out[0] == 0


def test_missing_field_raises():
    for outer in ({}, {"field788": {}},
                  {"field788": {"field950": {}}}):
        try:
            predicate_getter(outer, [None])
        except KeyError:
            pass
        else:
            raise AssertionError("expected KeyError for %r" % (outer,))


def test_default_arm_needs_no_field30():
    # The binary reads [member + 0x30] only on the override arm, so
    # the default arm succeeds without it.
    out = [None]
    assert predicate_getter(
        {"field788": {"field950": {"slot": DEFAULT_SLOT}}}, out) == 1
    assert out[0] == 0


def test_missing_field30_on_override_arm_raises():
    def override(obj, arg):
        return 1
    try:
        predicate_getter(
            {"field788": {"field950": {"slot": override}}}, [None])
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError for a missing field30")


def test_default_slot_compared_by_value_not_identity():
    # A rebuilt string equal to DEFAULT_SLOT is the same default
    # slot the binary compares by address value, even though it
    # is not the imported constant object. The default arm also
    # needs no field30.
    rebuilt = "".join(["default-", "0x5d89610"])
    assert rebuilt == DEFAULT_SLOT
    out = [None]
    outer = {"field788": {"field950": {"slot": rebuilt}}}
    assert predicate_getter(outer, out) == 1
    assert out[0] == 0


def test_str_subclass_slot_is_not_the_default_slot():
    # A str subclass compares through its own __eq__, so a
    # callable override slot whose __eq__ always answers True
    # must not alias the default address: it is called, and
    # its low byte is stored.
    calls = []

    class EvilSlot(str):
        def __new__(cls):
            return super().__new__(cls, "override-impl")

        def __eq__(self, other):
            return True

        def __call__(self, obj, arg):
            calls.append(arg)
            return 0x1AB

    out = [None]
    outer = {"field788": {"field950": {"slot": EvilSlot()},
                          "field30": 0}}
    assert predicate_getter(outer, out) == 1
    assert calls == [0x40]
    assert out[0] == 0xAB


def test_field30_and_return_are_exact_integers():
    # field30 is the qword at member+0x30 and the override return
    # is masked by movzbl: bool must not alias 1/0 and
    # float/str/None must be refused, not crash in the add/mask.
    for bad in (True, False, 1.0, "0x1000", None):
        try:
            predicate_getter(
                {"field788": member(lambda o, a: 1, field30=bad)},
                [None])
        except ValueError:
            pass
        else:
            raise AssertionError("field30=%r not refused" % (bad,))
        try:
            predicate_getter(
                {"field788": member(lambda o, a, bad=bad: bad)},
                [None])
        except ValueError:
            pass
        else:
            raise AssertionError("return=%r not refused" % (bad,))


def test_malformed_field30_unread_on_default_arm():
    # [member + 0x30] is read only on the override arm.
    out = [None]
    outer = {"field788": {"field950": {"slot": DEFAULT_SLOT},
                          "field30": "bad"}}
    assert predicate_getter(outer, out) == 1
    assert out[0] == 0


def test_out_must_be_one_element_list():
    # ``out`` mirrors the rsi pointer as a one-element list: a
    # dict silently took the store at key 0, an empty list crashed
    # with IndexError after the override had already been called,
    # and a longer list was accepted.
    calls = []

    def override(obj, arg):
        calls.append(arg)
        return 1

    for bad_out in ({}, [], [None, None], "x"):
        for slot in (DEFAULT_SLOT, override):
            try:
                predicate_getter({"field788": member(slot)}, bad_out)
            except ValueError:
                pass
            else:
                raise AssertionError("out=%r not refused" % (bad_out,))
    assert calls == []  # refused before the override ever ran
    out = [None]
    assert predicate_getter({"field788": member(override, field30=0)}, out) == 1
    assert out[0] == 1 and calls == [0x40]


def test_packet_records():
    records = json.loads((PACKET_DIR / "records.json").read_text())
    assert records["task_id"] == "RE-001"
    assert records["artifact"]["sha256"] == \
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    starts = [w["start"] for w in records["windows"]]
    assert starts == ["0x5eeb7a0", "0x5d89610"]
    # Semantic records only: no per-instruction mnemonic list.
    assert "instructions" not in records
    assert "mnemonics" not in records
    for name in ("function_0x5eeb7a0.txt", "function_0x5d89610.txt"):
        assert (PACKET_DIR / name).exists()



def test_pinned_constants_refused_0615():
    # DEFAULT_SLOT rebound sent the real default
    # slot down the override arm (or another spelling
    # down the default arm, storing 0 with no call),
    # and a narrowed MASK64 wrapped the override
    # argument at another width. A refused getter
    # stores nothing and calls nothing.
    names = ('MASK64', 'DEFAULT_SLOT')
    saved = {name: getattr(_mod0615, name) for name in names}
    try:
        for field in names:
            calls = []
            def slot(obj, arg):
                calls.append(arg)
                return 1
            out = [None]
            setattr(_mod0615, field, 0)
            try:
                predicate_getter({"field788": member(slot)}, out)
            except ValueError as exc:
                assert "not the pinned value" in str(exc), field
            else:
                raise AssertionError(
                    "tampered %s accepted" % field)
            finally:
                setattr(_mod0615, field, saved[field])
            assert out == [None] and calls == []
        del _mod0615.DEFAULT_SLOT
        out = [None]
        try:
            predicate_getter(
                {"field788": member(DEFAULT_SLOT)}, out)
        except ValueError as exc:
            assert "not the pinned value" in str(exc)
        else:
            raise AssertionError("deleted DEFAULT_SLOT accepted")
        assert out == [None]
    finally:
        for name, value in saved.items():
            setattr(_mod0615, name, value)
    out = [None]
    assert predicate_getter(
        {"field788": member(DEFAULT_SLOT)}, out) == 1
    assert out == [0]
    seen = []
    def override(obj, arg):
        seen.append(arg)
        return 0x101
    out = [None]
    outer = {"field788": member(override, field30=(1 << 64) - 0x40)}
    assert predicate_getter(outer, out) == 1
    assert seen == [0] and out == [1]
    assert default_predicate(None, 0) == 0


def main():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
    print("%d tests passed" % len(tests))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


def test_exact_dict_shapes_and_callable_slot():
    class Lying(dict):
        def __getitem__(self, key):
            return {"field788": {"field950": {"slot": DEFAULT_SLOT}},
                    "field950": {"slot": DEFAULT_SLOT},
                    "slot": DEFAULT_SLOT}[key]

    for outer in (Lying(),
                  {"field788": Lying()},
                  {"field788": {"field950": Lying()}},
                  {"field788": {"field950": {"slot": 7},
                                "field30": 0}}):
        try:
            predicate_getter(outer, [None])
        except ValueError:
            continue
        raise AssertionError("lying shape or non-callable slot accepted")
    out = [None]
    assert predicate_getter(
        {"field788": {"field950": {"slot": DEFAULT_SLOT}}}, out) == 1
    assert out == [0]


def test_respelled_field_keys_refuse_and_unread_arm_stays_unread():
    class Resp(str):
        pass
    cases = [
        {Resp("field788"): member(DEFAULT_SLOT)},
        {"field788": {Resp("field950"): {"slot": DEFAULT_SLOT},
                      "field30": 0}},
        {"field788": {"field950": {Resp("slot"): DEFAULT_SLOT},
                      "field30": 0}},
        {"field788": {"field950": {"slot": lambda o, a: 1},
                      Resp("field30"): 0}},
    ]
    for outer in cases:
        out = [None]
        try:
            predicate_getter(outer, out)
        except KeyError:
            pass
        else:
            raise AssertionError("respelled field key accepted")
        assert out == [None]
    # field30 is unread on the default arm, respelled or not.
    out = [None]
    outer = {"field788": {"field950": {"slot": DEFAULT_SLOT},
                          Resp("field30"): "bad"}}
    assert predicate_getter(outer, out) == 1 and out == [0]


def test_override_resizing_out_refuses_store():
    out = [None]
    def slot(obj, arg):
        out.append(9)
        return 1
    try:
        predicate_getter({"field788": member(slot)}, out)
    except ValueError:
        pass
    else:
        raise AssertionError("resized out accepted")
    assert out == [None, 9]
