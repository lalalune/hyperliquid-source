"""Tests for tools/group_sum_getter_115.py (node #115 group-sum
getter 0x5eeb670 with the nested group sum 0x5f6abb0).

Pytest-style test functions with a plain-python ``__main__`` runner
(pytest is not installed in this environment), printing
ALL TESTS PASSED only when every test passes.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import group_sum_getter_115 as m

PACKET = (Path(__file__).resolve().parents[1] / "research"
          / "work-items" / "RE-001-group-sum-getter-115")


def _obj(inline_descs, vec_descs, field70, vec_span=0, addr=0x1000,
         field10_addr=0x2000, field8c0="F8C0"):
    return {
        "addr": addr,
        "field10": {"addr": field10_addr, "field8c0": field8c0},
        "vec_begin": 0x3000,
        "vec_end": 0x3000 + vec_span,
        "field70": field70,
        "inline_descs": inline_descs,
        "vec_descs": vec_descs,
    }


def test_total_zero_returns_zero_without_calling_callee():
    calls = []
    obj = _obj([], [], 0)
    assert m.group_sum(obj, calls.append) == 0
    assert calls == []


def test_single_inline_group_sums_callee_returns():
    calls = []
    obj = _obj([(2, [{"field28": "A"}, {"field28": "B"}])], [], 1)
    assert m.group_sum(obj, lambda *a: 10) == 20
    assert calls == []


def test_callee_receives_exact_arguments():
    seen = []

    def callee(a1, a2, a3, a4, a5):
        seen.append((a1, a2, a3, a4, a5))
        return 1

    obj = _obj([(1, [{"field28": "ITEM"}])], [], 1,
               addr=0x1000, field10_addr=0x2000, field8c0="F8C0")
    assert m.group_sum(obj, callee) == 1
    assert seen == [("F8C0", 0x1000 + 0x1040, 0x2000 + 0x40,
                     "ITEM", 0x1000 + 0x1118)]


def test_callee_address_arguments_wrap_at_qword_width():
    # The address arguments are lea results in qword registers:
    # obj + 0x1040, [field10] + 0x40 and obj + 0x1118 wrap modulo
    # 2**64 instead of reaching the callee as unbounded integers.
    seen = []

    def callee(a1, a2, a3, a4, a5):
        seen.append((a1, a2, a3, a4, a5))
        return 1

    obj = _obj([(1, [{"field28": "ITEM"}])], [], 1,
               addr=(1 << 64) - 0x1000,
               field10_addr=(1 << 64) - 0x20, field8c0="F8C0")
    assert m.group_sum(obj, callee) == 1
    assert seen == [("F8C0", 0x40, 0x20, "ITEM", 0x118)]


def test_zero_count_group_contributes_nothing():
    obj = _obj([(0, []), (1, [{"field28": "X"}])], [], 2)
    assert m.group_sum(obj, lambda *a: 5) == 5


def test_inline_vector_boundary_at_index_eight():
    # 8 inline groups (indices 0..7) plus 1 vector group (index 8):
    # field70 = 8 inline slots, vec span = 1 entry * 16 bytes.
    inline = [(1, [{"field28": i}]) for i in range(8)]
    vec = [(2, [{"field28": "V0"}, {"field28": "V1"}])]
    obj = _obj(inline, vec, 8, vec_span=16)
    assert m.group_sum(obj, lambda *a: 1) == 10


def test_vector_only_group_past_index_eight():
    # total = vec span 2 entries * 16 bytes / 16 + field70 8 = 10,
    # so indices 0..7 read the (empty) inline descriptors and
    # indices 8 and 9 come from vec_descs.
    inline = [(0, []) for _ in range(8)]
    obj = _obj(inline, [(1, [{"field28": "A"}]),
                        (1, [{"field28": "B"}])], 8, vec_span=32)
    assert m.group_sum(obj, lambda *a: 3) == 6


def test_negative_total_is_a_model_guard():
    obj = _obj([], [], -1)
    try:
        m.group_sum(obj, lambda *a: 1)
    except ValueError:
        pass
    else:
        raise AssertionError("negative total must raise, not loop")


def test_getter_null_object_stores_zero_and_returns_one():
    out = [None]
    assert m.getter("ignored-outer", out, None, lambda *a: 9) == 1
    assert out[0] == 0


def test_getter_nonnull_stores_sum_and_returns_one():
    out = [None]
    obj = _obj([(2, [{"field28": "A"}, {"field28": "B"}])], [], 1)
    assert m.getter("ignored-outer", out, obj, lambda *a: 4) == 1
    assert out[0] == 8


def test_getter_ignores_outer():
    out = [None]
    obj = _obj([(1, [{"field28": "A"}])], [], 1)
    assert m.getter(None, out, obj, lambda *a: 7) == 1
    assert out[0] == 7


def test_qword_width_total_count_and_sum():
    # 0x5f6abb0 computes the total, the per-group count test and the
    # running sum at qword width: sar/add for the total
    # (0x5f6abd0/0x5f6abd4), cmpq/jb for the count
    # (0x5f6ac1f/0x5f6ac64) and add %rax,%rbx for the sum
    # (0x5f6ac61). Values are read modulo 2**64, not as unbounded
    # Python integers.
    big = (1 << 64) - 1
    # Running sum wraps: big + big == 2**64 - 2, not 2**65 - 2.
    obj = _obj([(2, [{"field28": 1}, {"field28": 2}])], [], 1)
    assert m.group_sum(obj, lambda *a: big) == (1 << 64) - 2
    # Total wraps to zero: span 16 sar 4 == 1, plus field70 big
    # wraps the qword total to 0, so the callee is never called.
    calls = []
    obj = _obj([], [], big, vec_span=16)
    assert m.group_sum(obj, calls.append) == 0
    assert calls == []
    # The span difference is a signed qword before the sar: an end
    # 16 below the begin (mod 2**64) shifts to -1, cancelling
    # field70 == 1 for a zero total.
    obj = _obj([], [], 1)
    obj["vec_begin"] = 0
    obj["vec_end"] = (1 << 64) - 16
    assert m.group_sum(obj, calls.append) == 0
    assert calls == []
    # A group count of 2**64 is the qword 0: the group contributes
    # nothing instead of indexing past its items.
    obj = _obj([((1 << 64), [])], [], 1)
    assert m.group_sum(obj, lambda *a: 5) == 0


def test_packet_checks():
    records = json.loads((PACKET / "records.json").read_text())
    assert records["task_id"] == "RE-001"
    assert records["node"] == 115
    assert records["artifact_sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    starts = {w["start"] for w in records["windows"]}
    assert starts == {"0x5eeb670", "0x5f6abb0"}
    manifest = (PACKET / "MANIFEST.sha256").read_text()
    for name in ("README.md", "records.json", "frames.txt",
                 "relocations.txt", "export_excerpts.py", "census.py",
                 "verify.py", "function_0x5eeb670.txt",
                 "function_0x5f6abb0.txt"):
        assert name in manifest, name



def test_bool_and_float_fields_refuse():
    for bad in (True, 1.5):
        for make in (lambda: m.group_sum(
                         _obj([], [], bad), lambda *a: 0),
                     lambda: m.group_sum(
                         _obj([(bad, [{"field28": 1}])], [], 1),
                         lambda *a: 1),
                     lambda: m.group_sum(
                         _obj([(1, [{"field28": 1}])], [], 1),
                         lambda *a: bad)):
            try:
                make()
                raise AssertionError("malformed field did not raise")
            except ValueError:
                pass
    # Wide-zero object pointer is the null object.
    out = [None]
    assert m.getter("x", out, 1 << 64, lambda *a: 1) == 1
    assert out == [0]


def test_getter_refuses_malformed_out_before_callee():
    # ``out`` is the documented one-element list mirroring the rsi
    # store pointer, as in the sibling getters at 0x5eeb610 and
    # 0x5eeb650: a dict must not silently take the store at key 0,
    # and a wrong-length list must refuse before the callee runs
    # instead of failing on the store afterwards.
    obj = _obj([(1, [{"field28": 1}])], [], 1)
    calls = []
    for bad_out in ({}, [], [None, None], (None,)):
        try:
            m.getter("x", bad_out, obj,
                     lambda *a: calls.append(a) or 1)
            raise AssertionError("malformed out did not raise: %r"
                                 % (bad_out,))
        except ValueError:
            pass
    assert calls == []
    # The null-object arm refuses a malformed out too, unmutated.
    bad = {}
    try:
        m.getter("x", bad, None, lambda *a: 1)
        raise AssertionError("dict out did not raise")
    except ValueError:
        pass
    assert bad == {}


def test_exact_object_and_descriptor_shapes_refuse():
    # Inexact shapes used to crash raw or alias the documented
    # plain shapes: a None/int/float/bool sum object raised a raw
    # TypeError, a dict inline_descs aliased the list by key, a
    # list descriptor aliased the (count, [items]) tuple, a dict
    # items aliased the item list by index, string items and list
    # items raised raw TypeErrors, and a non-callable callee
    # raised a raw TypeError on the calling arm.
    def expect_raises(fn, label):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(label)

    callee = lambda *a: 7  # noqa: E731
    expect_raises(lambda: m.group_sum(None, callee),
                  "None object did not raise")
    expect_raises(lambda: m.group_sum(5, callee),
                  "int object did not raise")
    expect_raises(lambda: m.getter("x", [0], 0.0, callee),
                  "float object did not raise")
    expect_raises(lambda: m.getter("x", [0], True, callee),
                  "bool object did not raise")
    expect_raises(
        lambda: m.group_sum(
            _obj({0: (1, [{"field28": "A"}])}, [], 1), callee),
        "dict inline_descs did not raise")
    expect_raises(
        lambda: m.group_sum(
            _obj([[1, [{"field28": "A"}]]], [], 1), callee),
        "list descriptor did not raise")
    expect_raises(
        lambda: m.group_sum(
            _obj([(1, {0: {"field28": "A"}})], [], 1), callee),
        "dict items did not raise")
    expect_raises(
        lambda: m.group_sum(_obj([(1, "x")], [], 1), callee),
        "string items did not raise")
    expect_raises(
        lambda: m.group_sum(_obj([(1, [["field28"]])], [], 1),
                            callee),
        "list item did not raise")
    bad_field10 = _obj([(1, [{"field28": "A"}])], [], 1)
    bad_field10["field10"] = [1]
    expect_raises(lambda: m.group_sum(bad_field10, callee),
                  "list field10 did not raise")
    expect_raises(
        lambda: m.group_sum(
            _obj([(1, [{"field28": "A"}])], [], 1), 5),
        "non-callable callee did not raise")

    # Zero-count groups never read their items or call the callee,
    # and exact shapes are unchanged.
    assert m.group_sum(_obj([(0, "x")], [], 1), 5) == 0
    assert m.group_sum(
        _obj([(2, [{"field28": "A"}, {"field28": "B"}])], [], 1),
        lambda *a: 10) == 20
    out = [9]
    assert m.getter("x", out, None, callee) == 1 and out == [0]


def test_undocumented_extra_keys_refuse():
    obj = _obj([(1, [{"field28": "A"}])], [], 1)
    obj["extra"] = 1
    for bad in (obj,
                _obj([(1, [{"field28": "A", "extra": 1}])], [], 1)):
        try:
            m.group_sum(bad, lambda *a: 1)
        except ValueError:
            pass
        else:
            raise AssertionError("undocumented extra key accepted")
    obj = _obj([(1, [{"field28": "A"}])], [], 1)
    obj["field10"]["extra"] = 1
    try:
        m.group_sum(obj, lambda *a: 1)
    except ValueError:
        pass
    else:
        raise AssertionError("field10 extra key accepted")
    assert m.group_sum(_obj([(1, [{"field28": "A"}])], [], 1),
                       lambda *a: 5) == 5


def test_str_subclass_keys_do_not_spell_fields():
    # A str-subclass key hash/eq-matches the documented field name, so
    # plain subscript read vec_*/field70/inline_descs/field10/addr/
    # field8c0/field28 from a key that is not the field name. Only an
    # exact str key spells a field; a missing one keeps KeyError, and
    # fields on unread arms (total 0, zero-count group) stay unread.
    class _Key(str):
        pass

    def expect_key_error(fn, label):
        try:
            fn()
        except KeyError:
            return
        raise AssertionError(label)

    callee = lambda *a: 7  # noqa: E731
    for name in ("vec_begin", "vec_end", "field70", "inline_descs",
                 "field10", "addr"):
        obj = _obj([(1, [{"field28": "A"}])], [], 1)
        obj[_Key(name)] = obj.pop(name)
        expect_key_error(lambda obj=obj: m.group_sum(obj, callee),
                         "subclass %s key did not raise" % name)
    for name in ("addr", "field8c0"):
        obj = _obj([(1, [{"field28": "A"}])], [], 1)
        obj["field10"][_Key(name)] = obj["field10"].pop(name)
        expect_key_error(lambda obj=obj: m.group_sum(obj, callee),
                         "subclass field10 %s key did not raise" % name)
    obj = _obj([(1, [{_Key("field28"): "A"}])], [], 1)
    expect_key_error(lambda: m.group_sum(obj, callee),
                     "subclass field28 key did not raise")
    # vec_descs is read only past index 7.
    inline = [(0, []) for _ in range(8)]
    obj = _obj(inline, [(1, [{"field28": "A"}])], 8, vec_span=16)
    obj[_Key("vec_descs")] = obj.pop("vec_descs")
    expect_key_error(lambda: m.group_sum(obj, callee),
                     "subclass vec_descs key did not raise")

    # Unread arms stay unread, and exact keys are unchanged.
    obj = _obj([], [], 0)
    obj[_Key("inline_descs")] = obj.pop("inline_descs")
    assert m.group_sum(obj, callee) == 0
    obj = _obj([(0, [])], [], 1)
    obj[_Key("field10")] = obj.pop("field10")
    obj[_Key("addr")] = obj.pop("addr")
    assert m.group_sum(obj, callee) == 0
    assert m.group_sum(
        _obj([(2, [{"field28": "A"}, {"field28": "B"}])], [], 1),
        lambda *a: 10) == 20


def test_vec_span_must_be_whole_descriptors():
    # The vec holds 16-byte descriptors: a span of 8 sar-floored
    # to zero descriptors and a span of 24 invented a second
    # group that crashed after the callee had run.
    calls = []
    for span in (8, 24, 40, 56, -8, -24):
        obj = _obj([(1, [{"field28": 1}])], [], 1, vec_span=span)
        try:
            m.group_sum(obj, calls.append)
        except ValueError:
            pass
        else:
            raise AssertionError("span %r accepted" % span)
    assert calls == []


def test_descriptor_count_beyond_items_refused():
    # A descriptor count past the supplied items ran the callee
    # for the prefix and then crashed with a raw IndexError.
    calls = []
    obj = _obj([(3, [{"field28": 1}])], [], 1)
    try:
        m.group_sum(obj, calls.append)
    except ValueError:
        pass
    else:
        raise AssertionError("count beyond items accepted")
    assert calls == []


def main():
    tests = [(k, v) for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    for name, fn in tests:
        fn()
        print("PASS %s" % name)
    print("ALL TESTS PASSED (%d tests)" % len(tests))
    return 0




import unittest as _unittest_1515
def _pinned_constants_refused_1515():
    # MASK64 rebound moved the qword width of the group total, counts,
    # results and address arguments; the name deleted crashed raw.
    import group_sum_getter_115 as mod
    names = ('MASK64')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.group_sum({'addr': 4096, 'field10': {'addr': 8192, 'field8c0': 1}, 'vec_begin': 12288, 'vec_end': 12288, 'field70': 1, 'inline_descs': [(1, [{'field28': 7}])], 'vec_descs': []}, lambda *a: 10)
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
    obj = {'addr': 4096,
           'field10': {'addr': 8192, 'field8c0': 1},
           'vec_begin': 12288, 'vec_end': 12288,
           'field70': 1,
           'inline_descs': [(1, [{'field28': 7}])],
           'vec_descs': []}
    assert mod.group_sum(obj, lambda *a: 10) == 10
    out = [None]
    assert mod.getter('ignored', out, None,
                      lambda *a: 10) == 1
    assert out[0] == 0
    assert mod.getter('ignored', out, obj,
                      lambda *a: 10) == 1
    assert out[0] == 10


class PinnedConstantsRefused1515(_unittest_1515.TestCase):
    def test_pinned_constants_refused_1515(self):
        _pinned_constants_refused_1515()

if __name__ == "__main__":
    raise SystemExit(main())
