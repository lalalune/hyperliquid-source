"""Tests for tools/object_teardown_56f50_115.py (node #115, RE-001).

Run without pytest (not installed on this VM) by importing the module
and calling every test_* function; research/work-items/
RE-001-object-teardown-56f50-115/verify.py does exactly that.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from object_teardown_56f50_115 import teardown as run_teardown


def _empty():
    return {
        "ptr_1f0": None, "flag_148": False,
        "buf_198": {"begin": False, "end_differs": False, "size": 0},
        "records": [],
        "record_array": {"begin": False, "size": 0},
        "flag_c8": False,
        "buf_118": {"begin": False, "end_differs": False, "size": 0},
        "buf_98": {"begin": False, "size": 0},
        "buf_80": {"begin": False, "size": 0},
        "strvec_68": [],
        "buf_68": {"begin": False, "size": 0},
        "buf_50": {"begin": False, "size": 0},
        "elems_38": [],
        "buf_38": {"begin": False, "size": 0},
        "elems_08": [],
        "buf_08": {"begin": False, "size": 0},
    }


def _record():
    return {
        "elem_210": None, "count_strings": [], "strvec": [],
        "strvec_buf": {"begin": False, "size": 0}, "flag_00": False,
        "buf_50": {"begin": False, "end_differs": False, "size": 0},
    }



def test_null_object_only_calls_member_and_returns_plainly():
    ops = run_teardown(_empty())
    assert ops == [("member_call", "obj+0xb0", 0x5D35C30),
                   ("plain_return",)], ops


def test_entry_pointer_calls_then_frees_0x10_first():
    obj = _empty()
    obj["ptr_1f0"] = "p"
    ops = run_teardown(obj)
    assert ops[0] == ("member_call", "obj+0x1f0", 0x5F3C850)
    assert ops[1] == ("free", "obj+0x1f0", 0x10)


def test_flags_cleared_only_when_nonzero():
    obj = _empty()
    obj["flag_148"] = True
    obj["flag_c8"] = True
    ops = run_teardown(obj)
    assert ("clear_flag", "obj+0x148") in ops
    assert ("clear_flag", "obj+0xc8") in ops
    assert ops.count(("clear_flag", "obj+0x148")) == 1


def test_reset_buffer_resets_before_freeing():
    obj = _empty()
    obj["buf_198"] = {"begin": True, "end_differs": True, "size": 0x40}
    ops = run_teardown(obj)
    assert ops[0] == ("reset_end", "obj+0x198")
    assert ops[1] == ("free_buffer", "obj+0x198", 0x40)


def test_reset_buffer_without_end_difference_skips_reset():
    obj = _empty()
    obj["buf_118"] = {"begin": True, "end_differs": False, "size": 0x10}
    ops = run_teardown(obj)
    assert ("reset_end", "obj+0x118") not in ops
    assert ("free_buffer", "obj+0x118", 0x10) in ops


def test_record_order_is_elem_then_reverse_count_then_strvec():
    obj = _empty()
    rec = _record()
    rec["elem_210"] = "e"
    rec["count_strings"] = [("a", None), ("b", 0x10)]
    rec["strvec"] = [("s", None)]
    rec["strvec_buf"] = {"begin": True, "size": 0x30}
    rec["flag_00"] = True
    rec["buf_50"] = {"begin": True, "end_differs": False, "size": 0x20}
    obj["records"] = [rec]
    obj["record_array"] = {"begin": True, "size": 0x218}
    ops = run_teardown(obj)
    assert ops[0] == ("member_call", "record0+0x210", 0x5D8D820)
    assert ops[1] == ("free", "record0+0x210", 0x290)
    # Count strings dispose in reverse: "b" (heap) before "a" (short).
    assert ops[2] == ("dispose_string", "record0+0x1f0[0]", "sized", 0x11)
    assert ops[3] == ("dispose_string", "record0+0x1f0[1]", "short")
    assert ops[4] == ("clear_count", "record0+0x68")
    assert ops[5] == ("dispose_string", "record0+0x1f8[0]", "short")
    assert ops[6] == ("reset_end", "record0+0x200")
    assert ops[7] == ("free_buffer", "record0+0x1f8", 0x30)
    assert ops[8] == ("clear_flag", "record0+0x00")
    assert ops[9] == ("free_buffer", "record0+0x50", 0x20)
    assert ops[10] == ("free_buffer", "obj+0x130", 0x218)


def test_empty_record_strvec_skips_end_reset():
    obj = _empty()
    rec = _record()
    rec["strvec_buf"] = {"begin": True, "size": 0x30}
    obj["records"] = [rec]
    ops = run_teardown(obj)
    assert ("reset_end", "record0+0x200") not in ops
    assert ("free_buffer", "record0+0x1f8", 0x30) in ops


def test_strvec_68_short_and_heap_and_buffer_free():
    obj = _empty()
    obj["strvec_68"] = [("a", None), ("b", 0x08)]
    obj["buf_68"] = {"begin": True, "size": 0x50}
    ops = run_teardown(obj)
    assert ("dispose_string", "obj+0x68[0]", "short") in ops
    assert ("dispose_string", "obj+0x68[1]", "sized", 0x09) in ops
    assert ("free_buffer", "obj+0x68", 0x50) in ops


def test_elems_38_member_call_then_string_then_buffer():
    obj = _empty()
    obj["elems_38"] = [(None, ("t", None)), ("m", ("u", 0x04))]
    obj["buf_38"] = {"begin": True, "size": 0x80}
    ops = run_teardown(obj)
    assert ("member_call", "obj+0x38[1]+0x38", 0x5D350C0) in ops
    assert ops.count(("member_call", "obj+0x38[0]+0x38", 0x5D350C0)) == 0
    assert ("dispose_string", "obj+0x38[1]", "sized", 0x05) in ops
    assert ("free_buffer", "obj+0x38", 0x80) in ops


def test_elems_08_two_strings_in_order_and_tail_exit():
    obj = _empty()
    obj["elems_08"] = [(("u", None), ("v", 0x04))]
    obj["buf_08"] = {"begin": True, "size": 0x40}
    ops = run_teardown(obj)
    tail = ops.index(("tail_free_buffer", "obj+0x08", 0x40))
    assert ops[tail - 2] == ("dispose_string", "obj+0x08[0]+0x20", "short")
    assert ops[tail - 1] == ("dispose_string", "obj+0x08[0]+0x00", "sized", 0x05)
    assert ops[-1] == ("tail_free_buffer", "obj+0x08", 0x40)


def test_capacities_and_buffer_sizes_read_at_qword_width():
    obj = _empty()
    obj["strvec_68"] = [("a", (1 << 64) + 7), ("b", -1)]
    obj["buf_68"] = {"begin": True, "size": (1 << 64) + 0x50}
    obj["buf_50"] = {"begin": False, "size": True}  # unread
    obj["buf_08"] = {"begin": True, "size": (1 << 64) + 0x40}
    ops = run_teardown(obj)
    assert ("dispose_string", "obj+0x68[0]", "sized", 8) in ops
    assert ("dispose_string", "obj+0x68[1]", "sized", 0) in ops
    assert ("free_buffer", "obj+0x68", 0x50) in ops
    assert ("tail_free_buffer", "obj+0x08", 0x40) in ops


def test_exact_shapes_refused_and_unread_slots_stay_unread():
    class EvilAnd(int):
        def __and__(self, other):
            return 0

    class DictSub(dict):
        pass

    class ListSub(list):
        pass

    class TupleSub(tuple):
        pass

    class StrSub(str):
        pass

    def refused(mutate):
        obj = _empty()
        mutate(obj)
        try:
            run_teardown(obj)
        except ValueError:
            return
        raise AssertionError("accepted malformed shape: %r" % (obj,))

    # Lying-__and__ qwords must not mask capacity/size to zero.
    refused(lambda o: o.update(strvec_68=[("a", EvilAnd(0x40))]))
    refused(lambda o: o.update(buf_68={"begin": True,
                                       "size": EvilAnd(0x40)}))
    refused(lambda o: o.update(buf_08={"begin": True,
                                       "size": EvilAnd(0x40)}))
    # Flags and buffer begin/end_differs are plain bools, not truthy.
    refused(lambda o: o.update(flag_148=1))
    refused(lambda o: o.update(flag_c8="yes"))
    refused(lambda o: o.update(buf_98={"begin": 1, "size": 8}))
    refused(lambda o: o.update(
        buf_198={"begin": False, "end_differs": "yes", "size": 0}))
    # Plain dicts with plain-str keys and every read member present.
    try:
        run_teardown(DictSub(_empty()))
        raise AssertionError("accepted dict-subclass object")
    except ValueError:
        pass
    refused(lambda o: o.update({StrSub("flag_148"): o.pop("flag_148")}))
    refused(lambda o: o.pop("buf_50"))
    refused(lambda o: o.update(buf_50=DictSub({"begin": True,
                                               "size": 8})))
    refused(lambda o: o.update(buf_50={StrSub("begin"): True,
                                       "size": 8}))
    refused(lambda o: o.update(buf_50={"size": 8}))
    refused(lambda o: o.update(buf_50={"begin": True}))
    refused(lambda o: o.update(buf_118={"begin": False, "size": 0}))
    # Vectors are plain lists; records are plain dicts.
    refused(lambda o: o.update(records=()))
    refused(lambda o: o.update(records=(r for r in [])))
    refused(lambda o: o.update(records=ListSub()))
    refused(lambda o: o.update(records=[DictSub(_record())]))
    refused(lambda o: o.update(records=[dict(_record(), flag_00=1)]))
    refused(lambda o: o.update(
        records=[dict(_record(), count_strings=(("a", None),))]))
    refused(lambda o: o.update(
        records=[dict(_record(), strvec=(s for s in []))]))
    # Strings and elements are plain 2-tuples, not duck unpackables.
    refused(lambda o: o.update(strvec_68=[["a", None]]))
    refused(lambda o: o.update(strvec_68=[{"a": 1, None: 2}]))
    refused(lambda o: o.update(strvec_68=[TupleSub(("a", None))]))
    refused(lambda o: o.update(elems_38=[[None, ("a", None)]]))
    refused(lambda o: o.update(elems_08=[[("a", None), ("b", None)]]))
    refused(lambda o: o.update(elems_38=()))
    refused(lambda o: o.update(elems_08=(e for e in [])))

    # Unread slots stay unread: extra members, a null-begin buffer's
    # size (junk or absent), string text, pointer identity.
    obj = _empty()
    obj["extra"] = {"junk": 1}
    obj["buf_50"] = {"begin": False, "size": True, "extra": 1}
    obj["buf_98"] = {"begin": False}
    obj["strvec_68"] = [(object(), None)]
    obj["ptr_1f0"] = object()
    obj["records"] = [dict(_record(), extra=1,
                           strvec_buf={"begin": False})]
    ops = run_teardown(obj)
    assert ops[0] == ("member_call", "obj+0x1f0", 0x5F3C850)
    assert ("dispose_string", "obj+0x68[0]", "short") in ops
    assert ops[-1] == ("plain_return",)


def test_null_qword_pointers_skip_member_calls():
    # +0x1f0, record +0x210 and element +0x38 are pointer qwords:
    # a plain 0 (or 2**64 wrapping to it) is the null that skips
    # the member call/free, exactly like None.
    for null_qword in (0, 2 ** 64):
        obj = _empty()
        obj["ptr_1f0"] = null_qword
        obj["records"] = [dict(_record(), elem_210=null_qword)]
        obj["elems_38"] = [(null_qword, ("a", None))]
        ops = run_teardown(obj)
        assert ops == [("clear_count", "record0+0x68"),
                       ("member_call", "obj+0xb0", 0x5D35C30),
                       ("dispose_string", "obj+0x38[0]", "short"),
                       ("plain_return",)], ops


def test_inexact_numeric_pointer_spellings_refuse():
    # Bool/int-subclass, float, complex, Decimal and Fraction spellings
    # of qword 0/1 compare equal to the exact qwords but are not pointer
    # qwords: +0x1f0, record +0x210 and element +0x38 must refuse them
    # instead of emitting a member call and sized free for a null.
    from decimal import Decimal
    from fractions import Fraction

    class Qword(int):
        pass

    for bad in (False, True, Qword(0), Qword(1), 0.0, 1.0, 0j, 1 + 0j,
                Decimal(0), Decimal(1), Fraction(0), Fraction(1)):
        for place in ("ptr_1f0", "elem_210", "elems_38"):
            obj = _empty()
            if place == "ptr_1f0":
                obj["ptr_1f0"] = bad
            elif place == "elem_210":
                obj["records"] = [dict(_record(), elem_210=bad)]
            else:
                obj["elems_38"] = [(bad, ("a", None))]
            try:
                run_teardown(obj)
            except ValueError:
                pass
            else:
                raise AssertionError((place, bad))


def test_refusals_are_static_for_exploding_repr():
    # Refusals must not render the refused value: formatting it with
    # %r would invoke its __repr__, letting a raising repr replace
    # the ValueError (and running repr side effects on refusal).
    class Evil:
        calls = 0

        def __repr__(self):
            type(self).calls += 1
            raise RuntimeError("repr boom")

    class EvilInt(int):
        calls = 0

        def __repr__(self):
            type(self).calls += 1
            raise RuntimeError("repr boom")

    class EvilStr(str):
        calls = 0

        def __repr__(self):
            type(self).calls += 1
            raise RuntimeError("repr boom")

    def refuses(fn):
        Evil.calls = 0
        EvilInt.calls = 0
        EvilStr.calls = 0
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("malformed value was not refused")
        assert Evil.calls == 0 and EvilInt.calls == 0
        assert EvilStr.calls == 0

    def with_field(field, value):
        obj = _empty()
        obj[field] = value
        return obj

    # _members: non-dict object, and non-plain-str required key.
    refuses(lambda: run_teardown(Evil()))
    obj = _empty()
    del obj["ptr_1f0"]
    obj[EvilStr("ptr_1f0")] = None
    refuses(lambda: run_teardown(obj))
    # _bool, _vector.
    refuses(lambda: run_teardown(with_field("flag_148", Evil())))
    refuses(lambda: run_teardown(with_field("records", Evil())))
    # _string, and _qword via a heap capacity.
    refuses(lambda: run_teardown(with_field("strvec_68", [Evil()])))
    refuses(lambda: run_teardown(
        with_field("strvec_68", [("a", EvilInt(1))])))
    # _pair.
    refuses(lambda: run_teardown(with_field("elems_38", [Evil()])))

    # Well-formed input is unchanged.
    assert run_teardown(_empty()) == [
        ("member_call", "obj+0xb0", 0x5D35C30), ("plain_return",)]


import unittest as _unittest_2115
def _pinned_constants_refused_2115():
    # MEMBER_CALL rebound to 0x1234 called a routine the binary never
    # calls; RECORD_STRIDE deleted was never read.
    import object_teardown_56f50_115 as mod
    def _empty2115():
        return {
            'ptr_1f0': None, 'flag_148': False,
            'buf_198': {'begin': False,
                        'end_differs': False,
                        'size': 0},
            'records': [],
            'record_array': {'begin': False, 'size': 0},
            'flag_c8': False,
            'buf_118': {'begin': False,
                        'end_differs': False,
                        'size': 0},
            'buf_98': {'begin': False, 'size': 0},
            'buf_80': {'begin': False, 'size': 0},
            'strvec_68': [],
            'buf_68': {'begin': False, 'size': 0},
            'buf_50': {'begin': False, 'size': 0},
            'elems_38': [],
            'buf_38': {'begin': False, 'size': 0},
            'elems_08': [],
            'buf_08': {'begin': False, 'size': 0}}
    names = ('ENTRY_CALL', 'ENTRY_SIZE', 'RECORD_CALL', 'RECORD_ELEM_SIZE',
             'MEMBER_CALL', 'ELEM_CALL', 'RECORD_STRIDE', 'MASK64',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.teardown(_empty2115())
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
        mod.MEMBER_CALL = 0x1234
        try:
            refused()
        finally:
            mod.MEMBER_CALL = saved['MEMBER_CALL']
        del mod.RECORD_STRIDE
        try:
            refused()
        finally:
            mod.RECORD_STRIDE = saved['RECORD_STRIDE']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.teardown(_empty2115()) == [
        ('member_call', 'obj+0xb0', 0x5D35C30),
        ('plain_return',)]
    obj = _empty2115()
    obj['ptr_1f0'] = 'p'
    ops = mod.teardown(obj)
    assert ops[0] == ('member_call', 'obj+0x1f0',
                      0x5F3C850)
    assert ops[1] == ('free', 'obj+0x1f0', 0x10)
    assert ops[-1] == ('plain_return',)



class PinnedConstantsRefused2115(_unittest_2115.TestCase):
    def test_pinned_constants_refused_2115(self):
        _pinned_constants_refused_2115()
