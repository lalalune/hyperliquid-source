"""Tests for tools/object_destructor_5b3a0_115.py.

Each test drives the model end to end: holder state in, ordered
observable-effect trace out. Pytest is not installed on this VM,
so the packet's verify.py invokes these functions directly.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from object_destructor_5b3a0_115 import (
    HELPER_RELEASE,
    MEMBER_CALL,
    PLT_DELETE,
    PLT_MEMSET,
    SUB_CLEAR,
    Holder,
    destruct,
)


def test_empty_holder_buffer_phase_still_runs():
    # Null members, empty list, null buffer begin with count 0:
    # the buffer phase still runs (memset with size 0, zeroing,
    # and the delete with size 0 since null != inline), the
    # sub-clear call still runs, and an inline sub-buffer
    # (begin == holder + 0x88) takes the plain return.
    holder = Holder(sub_buf_begin=0x1088)
    trace = destruct(holder, inline_base=0x1000)
    assert trace == [
        ("call", MEMBER_CALL, "+0x110"),
        ("memset", PLT_MEMSET, None, 0),
        ("zero", "+0xf0"),
        ("zero", "+0xe8"),
        ("free_buffer", PLT_DELETE, None, 0),
        ("call", SUB_CLEAR, "+0x58"),
    ]


def test_full_holder_phase_order():
    holder = Holder(
        member_160="m160",
        member_110=True,
        nodes=["n1", "n2"],
        buf_begin=0x5000,
        buf_count=3,
        member_d0="d0",
        member_c0="c0",
        member_b0="b0",
        sub_buf_begin=0x9000,
        sub_buf_count=2,
    )
    trace = destruct(holder, inline_base=0x1000)
    kinds = [t[0] for t in trace]
    assert kinds == [
        "release", "call",
        "free_node", "free_node",
        "memset", "zero", "zero", "free_buffer",
        "release", "release", "release",
        "call", "free_buffer_tail",
    ]
    assert trace[0] == ("release", HELPER_RELEASE, "+0x160")
    assert trace[1] == ("call", MEMBER_CALL, "+0x110")
    assert trace[4] == ("memset", PLT_MEMSET, 0x5000, 24)
    assert trace[7] == ("free_buffer", PLT_DELETE, 0x5000, 24)
    assert trace[8] == ("release", HELPER_RELEASE, "+0xd0")
    assert trace[11] == ("call", SUB_CLEAR, "+0x58")
    assert trace[12] == ("free_buffer_tail", PLT_DELETE, 0x9000, 16)


def test_inline_main_buffer_is_memset_but_not_freed():
    # begin == holder + 0x108: memset and zeroing still run,
    # but the buffer free is skipped.
    holder = Holder(buf_begin=0x1108, buf_count=1,
                    sub_buf_begin=0x1088)
    trace = destruct(holder, inline_base=0x1000)
    assert ("memset", PLT_MEMSET, 0x1108, 8) in trace
    assert not any(t[0] == "free_buffer" for t in trace)


def test_null_releases_skipped_but_member_called_before_list_free():
    holder = Holder(nodes=["n1"], sub_buf_begin=0x1088)
    trace = destruct(holder, inline_base=0x1000)
    assert trace == [
        ("call", MEMBER_CALL, "+0x110"),
        ("free_node", PLT_DELETE, 0x18, "n1"),
        ("memset", PLT_MEMSET, None, 0),
        ("zero", "+0xf0"),
        ("zero", "+0xe8"),
        ("free_buffer", PLT_DELETE, None, 0),
        ("call", SUB_CLEAR, "+0x58"),
    ]


def test_null_sub_buffer_begin_still_tail_freed_with_size():
    # A null begin that is not the inline address still reaches
    # the tail jump with size count * 8 (count 0 here).
    holder = Holder(sub_buf_begin=None, sub_buf_count=0)
    trace = destruct(holder, inline_base=0x1000)
    assert trace[-1] == ("free_buffer_tail", PLT_DELETE, None, 0)


def test_release_order_d0_c0_b0():
    holder = Holder(member_d0="d", member_b0="b",
                    sub_buf_begin=0x1088)
    trace = destruct(holder, inline_base=0x1000)
    releases = [t for t in trace if t[0] == "release"]
    assert releases == [("release", HELPER_RELEASE, "+0xd0"),
                        ("release", HELPER_RELEASE, "+0xb0")]


def test_counts_read_at_qword_width():
    holder = Holder(buf_begin=0x5000, buf_count=(1 << 61) + 3,
                    sub_buf_begin=0x9000, sub_buf_count=(1 << 61) + 2)
    trace = destruct(holder, inline_base=0x1000)
    assert ("memset", PLT_MEMSET, 0x5000, 24) in trace
    assert ("free_buffer", PLT_DELETE, 0x5000, 24) in trace
    assert trace[-1] == ("free_buffer_tail", PLT_DELETE, 0x9000, 16)
    holder = Holder(buf_count=True, sub_buf_begin=0x1088)
    try:
        destruct(holder, inline_base=0x1000)
    except ValueError:
        pass
    else:
        raise AssertionError("bool buf_count accepted")


def test_wide_inline_begin_pointers_are_inline():
    holder = Holder(buf_begin=(1 << 64) + 0x1108, buf_count=3,
                    sub_buf_begin=(1 << 64) + 0x1088,
                    sub_buf_count=1)
    trace = destruct(holder, inline_base=0x1000)
    assert ("memset", PLT_MEMSET, 0x1108, 24) in trace
    assert not [t for t in trace
                if t[0] in ("free_buffer", "free_buffer_tail")]


def test_exact_shapes_refused_before_trace():
    class MyInt(int):
        pass

    for holder, base in [
            (Holder(buf_count=MyInt(1), sub_buf_begin=0x1088), 0x1000),
            (Holder(sub_buf_begin=0x1088), True),
            (Holder(sub_buf_begin=0x1088, sub_buf_count=True), 0x1000),
            (Holder(member_110="false", sub_buf_begin=0x1088), 0x1000),
            (Holder(member_160=1, sub_buf_begin=0x1088), 0x1000)]:
        try:
            destruct(holder, inline_base=base)
        except ValueError:
            pass
        else:
            raise AssertionError("exact-shape guard missed: %r" % (holder,))
    try:
        Holder(nodes="ab")
    except ValueError:
        pass
    else:
        raise AssertionError("string nodes accepted")
    holder = Holder(sub_buf_begin=0x1088)
    holder.nodes = "ab"
    try:
        destruct(holder, inline_base=0x1000)
    except ValueError:
        pass
    else:
        raise AssertionError("mutated string nodes accepted")


def test_embedded_member_call_on_both_predecessors():
    call = ("call", MEMBER_CALL, "+0x110")
    for prior in (None, "owner"):
        prefix = [] if prior is None else [("release", HELPER_RELEASE, "+0x160")]
        for present in (False, True):
            trace = destruct(Holder(member_160=prior, member_110=present,
                                    nodes=["first"], sub_buf_begin=0x1088))
            assert trace[:len(prefix) + 2] == prefix + [
                call, ("free_node", PLT_DELETE, 0x18, "first")]
            assert trace.count(call) == 1


def test_mutex_result_controls_later_teardown():
    # 0x5d5b3b7 skips only the outer tracer release. Both paths
    # reach the same address calculation and mutex destructor.
    for tracer in (None, "tracer"):
        for marker in (False, True):
            state = Holder(member_160=tracer, member_110=marker,
                           nodes=["one"], member_d0="wrapper", sub_buf_count=1)
            prefix = [("release", HELPER_RELEASE, "+0x160")] if tracer else []
            prefix.append(("call", 0x60D5170, "+0x110"))
            expected = prefix + [
                ("free_node", PLT_DELETE, 0x18, "one"),
                ("memset", PLT_MEMSET, None, 0),
                ("zero", "+0xf0"), ("zero", "+0xe8"),
                ("free_buffer", PLT_DELETE, None, 0),
                ("release", HELPER_RELEASE, "+0xd0"),
                ("call", SUB_CLEAR, "+0x58"),
                ("free_buffer_tail", PLT_DELETE, None, 8),
            ]
            for result in (0, 16, 110, 1 << 32, 16 - (1 << 32), (1 << 32) + 110):
                assert destruct(state, mutex_result=result) == expected
            for result in (1, 15, 17, 32, 109, 111, 126, 256, -1, (1 << 32) + 1):
                assert destruct(state, mutex_result=result) == prefix + [
                    ("abort", 0x63F0BF0, result & 0xFFFFFFFF)]


def test_mutex_result_is_an_exact_integer():
    for bad in (False, True, 0.0, "0", None):
        try:
            destruct(Holder(), mutex_result=bad)
        except ValueError:
            continue
        raise AssertionError("invalid pthread result accepted")


def test_null_buffer_begin_with_nonzero_size_refused():
    # The buffer phase memsets through buf_begin: a null begin
    # (None, 0, or a wide zero) with a nonzero byte size cannot
    # produce a teardown trace. A size wrapping to zero at
    # qword width still reaches the pinned null arm.
    for begin in (None, 0, 1 << 64):
        try:
            destruct(Holder(buf_begin=begin, buf_count=3,
                            sub_buf_begin=0x1088))
        except ValueError:
            pass
        else:
            raise AssertionError("null begin %r accepted" % (begin,))
    trace = destruct(Holder(buf_begin=None, buf_count=1 << 61,
                            sub_buf_begin=0x1088))
    assert ("memset", PLT_MEMSET, None, 0) in trace
    assert ("free_buffer", PLT_DELETE, None, 0) in trace


def test_deleted_modelled_fields_refused():
    # A field deleted after construction used to crash with a raw
    # AttributeError; every modelled field destruct() reads must
    # refuse with ValueError instead.
    for name in ("member_160", "member_110", "nodes", "buf_begin",
                 "buf_count", "member_d0", "member_c0", "member_b0",
                 "sub_buf_begin", "sub_buf_count"):
        holder = Holder(member_160="m", nodes=["n"], buf_begin=0x5000,
                        buf_count=1, member_d0="d", sub_buf_begin=0x1088)
        delattr(holder, name)
        try:
            destruct(holder)
        except ValueError:
            continue
        raise AssertionError("deleted %s accepted" % name)


def test_respelled_or_class_spelled_holder_fields_refused():
    class Resp(str):
        pass

    for name in ("member_160", "member_110", "nodes", "buf_begin",
                 "buf_count", "member_d0", "member_c0", "member_b0",
                 "sub_buf_begin", "sub_buf_count"):
        holder = Holder(member_160="m", nodes=["n"], buf_begin=0x5000,
                        buf_count=1, member_d0="d", sub_buf_begin=0x1088)
        holder.__dict__[Resp(name)] = holder.__dict__.pop(name)
        try:
            destruct(holder)
        except ValueError:
            continue
        raise AssertionError("respelled %s accepted" % name)
    # A deleted slot spelled by a class attribute is not stored.
    holder = Holder(member_160="m", sub_buf_begin=0x1088)
    del holder.member_160
    Holder.member_160 = "m"
    try:
        try:
            destruct(holder)
        except ValueError:
            pass
        else:
            raise AssertionError("class-spelled member_160 accepted")
    finally:
        del Holder.member_160
    # Exact stored fields still destruct as before.
    trace = destruct(Holder(sub_buf_begin=0x1088), inline_base=0x1000)
    assert trace[0] == ("call", MEMBER_CALL, "+0x110")


def test_zero_qword_member_pointers_treated_as_null():
    baseline = destruct(Holder(), inline_base=0x1000)
    for null_ptr in (0, 1 << 64):
        h = Holder(member_160=null_ptr, member_d0=null_ptr,
                   member_c0=null_ptr, member_b0=null_ptr)
        assert destruct(h, inline_base=0x1000) == baseline
    try:
        destruct(Holder(member_160=False), inline_base=0x1000)
    except ValueError:
        pass
    else:
        raise AssertionError("bool member_160 accepted")
