"""Tests for tools/plain_field_getters_115.py.

Run under pytest when available, or directly with plain python3 via
the ``__main__`` runner below (pytest is not installed on this VM).
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from plain_field_getters_115 import (  # noqa: E402
    getter_a, getter_b, getter_c, getter_d, getter_e, getter_f)

PACKET_DIR = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-plain-field-getters-115"


def _outer():
    return {"field788": {
        "field30": {"fieldb30": -42, "field1008": 0x123456789ABCDEF0},
        "field8e8": {"fieldcd0": 7, "fielda70": 8, "fielda78": 9},
        "field928": 0xFFFFFFFFFFFFFFFF,
    }}


def test_getter_a_signed_field():
    out = [None]
    assert getter_a(_outer(), out) == 1
    assert out[0] == -42


def test_getter_a_boundary_values():
    for value in (-2147483648, -1, 0, 2147483647):
        outer = _outer()
        outer["field788"]["field30"]["fieldb30"] = value
        out = [None]
        assert getter_a(outer, out) == 1
        assert out[0] == value


def test_getter_b_sub30_field():
    out = [None]
    assert getter_b(_outer(), out) == 1
    assert out[0] == 0x123456789ABCDEF0


def test_getters_c_d_e_share_sub8e8_but_differ():
    outer = _outer()
    out_c, out_d, out_e = [None], [None], [None]
    assert getter_c(outer, out_c) == 1
    assert getter_d(outer, out_d) == 1
    assert getter_e(outer, out_e) == 1
    assert (out_c[0], out_d[0], out_e[0]) == (7, 8, 9)


def test_getter_f_direct_member_field():
    out = [None]
    assert getter_f(_outer(), out) == 1
    assert out[0] == 0xFFFFFFFFFFFFFFFF


def test_getters_read_only_their_own_field():
    outer = _outer()
    outer["field788"]["field8e8"]["fielda70"] = 12345
    out = [None]
    assert getter_e(outer, out) == 1
    assert out[0] == 9
    outer["field788"]["field30"]["field1008"] = 555
    assert getter_a(outer, out) == 1
    assert out[0] == -42


def test_missing_field_guards():
    try:
        getter_a({"field788": {}}, [None])
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError for missing sub-object")
    try:
        getter_f({"field788": {}}, [None])
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError for missing field")


def test_fields_read_at_native_width():
    # Getter A's movslq reads the raw dword: 0xffffffff is -1, and
    # 0x80000000 is the signed minimum; bits above the dword are not
    # part of the field.
    for raw, expected in ((0xFFFFFFFF, -1), (0x80000000, -2147483648),
                          ((1 << 32) + 7, 7), (-0x80000001, 0x7fffffff)):
        outer = _outer()
        outer["field788"]["field30"]["fieldb30"] = raw
        out = [None]
        assert getter_a(outer, out) == 1
        assert out[0] == expected
    # Each qword load must retain bit 32 and discard bit 64.
    for raw, expected in (((1 << 64) + 5, 5), (-1, (1 << 64) - 1),
                          (1 << 32, 1 << 32)):
        for getter, path, key in ((getter_b, "field30", "field1008"),
                                  (getter_c, "field8e8", "fieldcd0"),
                                  (getter_d, "field8e8", "fielda70"),
                                  (getter_e, "field8e8", "fielda78"),
                                  (getter_f, None, "field928")):
            outer = _outer()
            member = outer["field788"]
            fields = member if path is None else member[path]
            fields[key] = raw
            out = [None]
            assert getter(outer, out) == 1
            assert out[0] == expected


def test_packet_checks():
    records = json.loads((PACKET_DIR / "records.json").read_text())
    assert records["task"] == "RE-001"
    assert records["artifact_sha256"] == \
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    assert len(records["windows"]) == 6
    for target in ("0x5eeb250", "0x5eeb270", "0x5eeb2f0",
                   "0x5eeb320", "0x5eeb350", "0x5eeb380"):
        census = records["census"][target]
        assert census["direct_calls"] == []
        assert census["tail_jumps"] == []
        assert census["qword_hits_whole_file"] == []
    for name in ("function_0x5eeb250.txt", "function_0x5eeb270.txt",
                 "function_0x5eeb2f0.txt", "function_0x5eeb320.txt",
                 "function_0x5eeb350.txt", "function_0x5eeb380.txt"):
        text = (PACKET_DIR / name).read_text()
        assert "endbr64" in text
        assert "ret" in text



def test_bool_and_float_fields_refuse():
    # Bool/float fields are not qword/dword spellings: they
    # refuse instead of aliasing 1 / raising TypeError, and
    # out is left untouched.
    for bad in (True, 1.5):
        outer = _outer()
        outer["field788"]["field30"]["fieldb30"] = bad
        out = ["untouched"]
        try:
            getter_a(outer, out)
            raise AssertionError("malformed field did not raise")
        except ValueError:
            pass
        assert out == ["untouched"]
        outer = _outer()
        outer["field788"]["field928"] = bad
        try:
            getter_f(outer, out)
            raise AssertionError("malformed field did not raise")
        except ValueError:
            pass
        assert out == ["untouched"]

def test_out_slot_must_be_one_element_list():
    # ``out`` is documented as a one-element list: a dict silently
    # took the store at key 0, an empty list raised IndexError, and
    # a longer list was accepted. Every getter must refuse instead.
    for getter in (getter_a, getter_b, getter_c, getter_d, getter_e,
                   getter_f):
        for bad in ({}, [], [None, None]):
            try:
                getter(_outer(), bad)
                raise AssertionError("malformed out slot did not raise")
            except ValueError:
                pass
            assert bad in ({}, [], [None, None])


def test_inexact_shapes_refuse():
    # The state shapes are plain dicts: a list or string record
    # crashed raw on its field read, a dict subclass can lie
    # through __getitem__ about the member or sub-object a
    # getter loads, and a foreign __getitem__ spelling was
    # walked as a record. Each getter refuses with ValueError;
    # records off its own read path stay unread, and a missing
    # field still raises KeyError.
    class LyingDict(dict):
        pass

    class FakeGetItem:
        def __init__(self, d):
            self._d = d

        def __getitem__(self, k):
            return self._d[k]

    member = {"field30": {"fieldb30": -42, "field1008": 7},
              "field8e8": {"fieldcd0": 3, "fielda70": 4,
                           "fielda78": 9},
              "field928": 11}
    cases = [
        lambda: getter_a([], [None]),
        lambda: getter_a({"field788": "x"}, [None]),
        lambda: getter_b({"field788": {"field30": []}}, [None]),
        lambda: getter_c({"field788": {"field8e8": []}}, [None]),
        lambda: getter_f(LyingDict(field788=member), [None]),
        lambda: getter_f(FakeGetItem({"field788": member}), [None]),
        lambda: getter_f({"field788": LyingDict(field928=5)}, [None]),
        lambda: getter_b({"field788": {"field30": LyingDict(
            field1008=7)}}, [None]),
        lambda: getter_e({"field788": {"field8e8": LyingDict(
            fielda78=9)}}, [None]),
    ]
    for fn in cases:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("inexact shape not refused")
    # Unread sub-objects stay unread: getter F reads neither
    # sub-object, getter A never reads the +0x8e8 sub-object.
    outer = _outer()
    outer["field788"]["field30"] = []
    outer["field788"]["field8e8"] = []
    out = [None]
    assert getter_f(outer, out) == 1 and out[0] == 0xFFFFFFFFFFFFFFFF
    outer = _outer()
    outer["field788"]["field8e8"] = []
    assert getter_a(outer, out) == 1 and out[0] == -42
    try:
        getter_a({}, [None])
    except KeyError:
        pass
    else:
        raise AssertionError("missing field788 did not raise KeyError")


def test_extra_keys_refuse():
    # The documented shapes are closed: an extra key at any
    # level on the read path refuses before the store, while a
    # missing documented field still raises KeyError.
    def with_bogus(path):
        outer = _outer()
        node = outer
        for key in path:
            node = node[key]
        node["bogus"] = 1
        return outer

    for getter, path in (
            (getter_a, ()),
            (getter_f, ("field788",)),
            (getter_b, ("field788", "field30")),
            (getter_e, ("field788", "field8e8"))):
        out = [None]
        try:
            getter(with_bogus(path), out)
        except ValueError:
            pass
        else:
            raise AssertionError("extra key accepted")
        assert out == [None]


def test_str_subclass_keys_refuse():
    # A str-subclass key equals the documented field name, so it
    # slipped past the closed-shape set difference; exact-str
    # keys are required at every level on the read path, and the
    # store must not happen.
    class S(str):
        pass

    cases = []
    outer = _outer()
    outer[S("field788")] = outer.pop("field788")
    cases.append((getter_f, outer))
    outer = _outer()
    member = outer["field788"]
    member[S("field928")] = member.pop("field928")
    cases.append((getter_f, outer))
    outer = _outer()
    sub30 = outer["field788"]["field30"]
    sub30[S("fieldb30")] = sub30.pop("fieldb30")
    cases.append((getter_a, outer))
    outer = _outer()
    sub8e8 = outer["field788"]["field8e8"]
    sub8e8[S("fielda78")] = sub8e8.pop("fielda78")
    cases.append((getter_e, outer))
    for getter, bad in cases:
        out = [None]
        try:
            getter(bad, out)
        except ValueError:
            pass
        else:
            raise AssertionError("str-subclass key accepted")
        assert out == [None]
    out = [None]
    assert getter_f(_outer(), out) == 1 and out[0] == 0xFFFFFFFFFFFFFFFF


TESTS = [
    test_getter_a_signed_field,
    test_getter_a_boundary_values,
    test_getter_b_sub30_field,
    test_getters_c_d_e_share_sub8e8_but_differ,
    test_getter_f_direct_member_field,
    test_getters_read_only_their_own_field,
    test_missing_field_guards,
    test_fields_read_at_native_width,
    test_bool_and_float_fields_refuse,
    test_out_slot_must_be_one_element_list,
    test_inexact_shapes_refuse,
    test_extra_keys_refuse,
    test_str_subclass_keys_refuse,
    test_packet_checks,
]


def main():
    for test in TESTS:
        test()
        print("ok %s" % test.__name__)
    print("%d tests passed" % len(TESTS))
    return 0




import unittest as _unittest_1515
def _pinned_constants_refused_1515():
    # MASK64 rebound moved the qword width of the getter B-F field
    # loads; the name deleted crashed raw.
    import plain_field_getters_115 as mod
    names = ('MASK64')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.getter_b({'field788': {'field30': {'field1008': 7}}}, [None])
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
        mod.MASK64 = 0
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
        del mod.MASK64
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    outer = {'field788': {
        'field30': {'fieldb30': -42, 'field1008': 7},
        'field8e8': {'fieldcd0': 8, 'fielda70': 9,
                     'fielda78': 10},
        'field928': 11}}
    out = [None]
    assert mod.getter_a(outer, out) == 1 and out[0] == -42
    assert mod.getter_b(outer, out) == 1 and out[0] == 7
    assert mod.getter_c(outer, out) == 1 and out[0] == 8
    assert mod.getter_d(outer, out) == 1 and out[0] == 9
    assert mod.getter_e(outer, out) == 1 and out[0] == 10
    assert mod.getter_f(outer, out) == 1 and out[0] == 11


class PinnedConstantsRefused1515(_unittest_1515.TestCase):
    def test_pinned_constants_refused_1515(self):
        _pinned_constants_refused_1515()

if __name__ == "__main__":
    raise SystemExit(main())
