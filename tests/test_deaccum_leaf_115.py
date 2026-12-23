"""Tests for node #115's gated de-accumulation leaf at 0x5f6b620.

Each case is a target-grounded expectation read off the verbatim
disassembly in research/work-items/RE-001-deaccum-leaf-115/.
Run from the repository root: python3 tests/test_deaccum_leaf_115.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from deaccum_leaf_115 import deaccumulate, deaccumulate_from_obj  # noqa: E402
import deaccum_leaf_115 as _mod0615

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-deaccum-leaf-115"
MASK64 = (1 << 64) - 1


def check(name, actual, expected):
    if actual != expected:
        raise AssertionError("%s: got %r, want %r" % (name, actual, expected))



def test_fields_read_exactly_before_first_store():
    base = {"fb0": 100, "fb8": 50, "fc0": True}
    try:
        deaccumulate(base, {"b5": 1, "80": 10, "88": 30})
        raise AssertionError("bool counter did not raise")
    except ValueError:
        pass
    assert base == {"fb0": 100, "fb8": 50, "fc0": True}
    # Zero flag byte: counter/element fields stay unread.
    base = {"fb0": True, "fb8": True, "fc0": True}
    assert deaccumulate(base, {"b5": 256, "80": True,
                               "88": True}) is False
    assert base == {"fb0": True, "fb8": True, "fc0": True}
    try:
        deaccumulate({"fb0": 1, "fb8": 1, "fc0": 1},
                     {"b5": True, "80": 0, "88": 0})
        raise AssertionError("bool flag did not raise")
    except ValueError:
        pass

def main():
    # Flag byte zero: no mutation at all, returns False.
    base = {"fb0": 100, "fb8": 50, "fc0": 3}
    check("flag zero returns False",
          deaccumulate(base, {"b5": 0, "80": 10, "88": 30}), False)
    check("flag zero leaves base untouched", base,
          {"fb0": 100, "fb8": 50, "fc0": 3})
    # Basic apply: fb0 += 88 - 80, fc0 -= 1, fb8 -= 88.
    base = {"fb0": 100, "fb8": 50, "fc0": 3}
    check("flag nonzero returns True",
          deaccumulate(base, {"b5": 1, "80": 10, "88": 30}), True)
    check("basic fb0", base["fb0"], 120)
    check("basic fc0", base["fc0"], 2)
    check("basic fb8", base["fb8"], 20)
    # Any nonzero flag byte applies, including 0xFF.
    base = {"fb0": 0, "fb8": 0, "fc0": 1}
    check("flag 0xFF applies",
          deaccumulate(base, {"b5": 0xFF, "80": 0, "88": 0}), True)
    check("flag 0xFF fc0", base["fc0"], 0)
    # Wrapping 64-bit edges.
    base = {"fb0": 0, "fb8": 0, "fc0": 0}
    deaccumulate(base, {"b5": 1, "80": 1, "88": 0})
    check("wrap fb0", base["fb0"], MASK64)
    check("wrap fc0", base["fc0"], MASK64)
    check("wrap fb8 zero minus zero", base["fb8"], 0)
    base = {"fb0": 7, "fb8": 3, "fc0": 9}
    deaccumulate(base, {"b5": 1, "80": 0, "88": 5})
    check("wrap fb8", base["fb8"], MASK64 - 1)
    # Inverse relation: accumulate then deaccumulate restores the
    # three counters (accumulation-leaf updates, applied inline).
    base = {"fb0": 1000, "fb8": 500, "fc0": 42, "other": 77}
    elt = {"b5": 1, "80": 10, "88": 30}
    base["fb0"] = (base["fb0"] + elt["80"] - elt["88"]) & MASK64
    base["fb8"] = (base["fb8"] + elt["88"]) & MASK64
    base["fc0"] = (base["fc0"] + 1) & MASK64
    check("accumulate then deaccumulate applies",
          deaccumulate(base, elt), True)
    check("inverse fb0", base["fb0"], 1000)
    check("inverse fb8", base["fb8"], 500)
    check("inverse fc0", base["fc0"], 42)
    check("unrelated field untouched", base["other"], 77)
    # Missing-field guards.
    for bad_base in ({"fb8": 0, "fc0": 0}, {"fb0": 0, "fc0": 0},
                     {"fb0": 0, "fb8": 0}):
        try:
            deaccumulate(bad_base, {"b5": 1, "80": 0, "88": 0})
        except KeyError:
            pass
        else:
            raise AssertionError("missing base field not rejected")
    for bad_elt in ({"80": 0, "88": 0}, {"b5": 1, "88": 0},
                    {"b5": 1, "80": 0}):
        try:
            deaccumulate({"fb0": 0, "fb8": 0, "fc0": 0}, bad_elt)
        except KeyError:
            pass
        else:
            raise AssertionError("missing element field not rejected")
    # Caller-terms wrapper: obj+0xff0/+0xff8/+0x1000.
    obj = {"ff0": 100, "ff8": 50, "1000": 3}
    check("obj wrapper applies",
          deaccumulate_from_obj(obj, {"b5": 1, "80": 10, "88": 30}),
          True)
    check("obj ff0", obj["ff0"], 120)
    check("obj ff8", obj["ff8"], 20)
    check("obj 1000", obj["1000"], 2)
    obj = {"ff0": 100, "ff8": 50, "1000": 3}
    check("obj wrapper flag zero",
          deaccumulate_from_obj(obj, {"b5": 0, "80": 10, "88": 30}),
          False)
    check("obj wrapper flag zero untouched", obj,
          {"ff0": 100, "ff8": 50, "1000": 3})
    try:
        deaccumulate_from_obj({"ff8": 0, "1000": 0},
                              {"b5": 1, "80": 0, "88": 0})
    except KeyError:
        pass
    else:
        raise AssertionError("missing obj field not rejected")
    # Gated off: the flag byte gates the whole update, so the
    # counter/element qwords are never read and need not be present.
    base = {"fb0": 100, "fb8": 50, "fc0": 3}
    check("flag zero needs no element qwords",
          deaccumulate(base, {"b5": 0}), False)
    check("flag zero qword-less base untouched", base,
          {"fb0": 100, "fb8": 50, "fc0": 3})
    check("flag zero needs no base fields",
          deaccumulate({}, {"b5": 0}), False)
    check("flag 256 is byte 0 and gates off",
          deaccumulate({}, {"b5": 256}), False)
    check("obj wrapper flag zero needs no obj fields",
          deaccumulate_from_obj({}, {"b5": 0}), False)
    # Packet checks: semantic records carry the census and no
    # instruction-level detail.
    records = json.loads((PACKET / "records.json").read_text())
    check("records census direct calls",
          records["census"]["leaf_0x5f6b620"]["direct_calls"],
          ["0x5f53747", "0x5f537af", "0x5f5390a"])
    check("records census tail jumps",
          records["census"]["leaf_0x5f6b620"]["tail_jumps"],
          ["0x5f45d50", "0x5f45df6"])
    check("records call sites", len(records["call_sites"]), 5)
    if "endbr64" in json.dumps(records):
        raise AssertionError("records carry instruction-level detail")
    print("OK: 31 checks passed")



def test_exact_dict_shapes():
    # A dict subclass can lie about the flag/counters; the
    # records are plain dicts. The zero-flag arm still reads no
    # base/obj at all, so its shape stays unread there.
    class LyingDict(dict):
        pass
    elt = {"b5": 1, "80": 10, "88": 30}
    for fn in (lambda: deaccumulate(
                   LyingDict(fb0=100, fb8=50, fc0=3), elt),
               lambda: deaccumulate(
                   {"fb0": 100, "fb8": 50, "fc0": 3},
                   LyingDict(elt)),
               lambda: deaccumulate_from_obj(
                   LyingDict(ff0=100, ff8=50, **{"1000": 3}), elt)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("dict subclass not refused")
    assert deaccumulate(None, {"b5": 0}) is False
    assert deaccumulate_from_obj(None, {"b5": 0}) is False


def test_field_keys_must_be_exact_strings():
    # A str subclass key hash-equals the field name without being
    # it, and a lying subclass can claim equality with a name it
    # does not spell; neither may supply the flag byte or a
    # counter the record never carried under that exact field.
    class Key(str):
        pass

    class LyingKey(str):
        def __new__(cls):
            return str.__new__(cls, "zzz")

        def __hash__(self):
            return hash("b5")

        def __eq__(self, other):
            return True

    base = {"fb0": 100, "fb8": 50, "fc0": 3}
    elt = {"b5": 1, "80": 10, "88": 30}
    aliased_base = dict(base)
    aliased_base[Key("fb0")] = aliased_base.pop("fb0")
    aliased_obj = {"ff0": 100, "ff8": 50, "1000": 3}
    aliased_obj[Key("ff0")] = aliased_obj.pop("ff0")
    for fn in (lambda: deaccumulate(
                   dict(base), {Key("b5"): 1, "80": 10, "88": 30}),
               lambda: deaccumulate(
                   dict(base), {LyingKey(): 1, "80": 10, "88": 30}),
               lambda: deaccumulate(aliased_base, elt),
               lambda: deaccumulate(
                   dict(base), {"b5": 1, Key("80"): 10, "88": 30}),
               lambda: deaccumulate_from_obj(aliased_obj, elt)):
        try:
            fn()
        except KeyError:
            pass
        else:
            raise AssertionError("aliased field key not refused")
    assert aliased_base[Key("fb0")] == 100
    assert aliased_obj[Key("ff0")] == 100
    # Exact keys still apply, and the zero-flag arm still reads
    # no counter fields at all.
    assert deaccumulate(base, elt) is True
    assert base == {"fb0": 120, "fb8": 20, "fc0": 2}
    assert deaccumulate({}, {"b5": 0}) is False


if __name__ == "__main__":
    main()
    test_fields_read_exactly_before_first_store()
    test_exact_dict_shapes()
    test_field_keys_must_be_exact_strings()
    test_pinned_constants_refused_0615()


def test_pinned_constants_refused_0615():
    # A narrowed MASK64 wrapped fb0/fb8/fc0 at
    # another width than the native qwords. A
    # refused leaf stores nothing; the zero-flag arm
    # still reads no counter fields and stays a
    # no-op even with the constant tampered.
    saved = _mod0615.MASK64
    elt = {"b5": 1, "80": 10, "88": 30}
    try:
        _mod0615.MASK64 = 0xff
        base = {"fb0": 100, "fb8": 50, "fc0": 3}
        try:
            deaccumulate(base, elt)
        except ValueError as exc:
            assert "not the pinned value" in str(exc)
        else:
            raise AssertionError("tampered MASK64 accepted")
        assert base == {"fb0": 100, "fb8": 50, "fc0": 3}
        obj = {"ff0": 100, "ff8": 50, "1000": 3}
        try:
            deaccumulate_from_obj(obj, elt)
        except ValueError as exc:
            assert "not the pinned value" in str(exc)
        else:
            raise AssertionError(
                "tampered MASK64 accepted via obj wrapper")
        assert obj == {"ff0": 100, "ff8": 50, "1000": 3}
        assert deaccumulate({}, {"b5": 0}) is False
        assert deaccumulate_from_obj({}, {"b5": 0}) is False
        del _mod0615.MASK64
        base = {"fb0": 100, "fb8": 50, "fc0": 3}
        try:
            deaccumulate(base, elt)
        except ValueError as exc:
            assert "not the pinned value" in str(exc)
        else:
            raise AssertionError("deleted MASK64 accepted")
        assert base == {"fb0": 100, "fb8": 50, "fc0": 3}
    finally:
        _mod0615.MASK64 = saved
    base = {"fb0": 0, "fb8": 0, "fc0": 0}
    assert deaccumulate(base, {"b5": 1, "80": 1, "88": 0}) is True
    assert base == {"fb0": MASK64, "fb8": 0, "fc0": MASK64}
    assert deaccumulate({}, {"b5": 0}) is False
