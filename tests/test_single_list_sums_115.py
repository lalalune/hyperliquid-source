"""Tests for the node #115 single-list field sums (RE-001).

Runs under pytest when available; also runnable directly with plain
python3 (pytest is not installed on this VM), via the __main__ runner
below. Expectations are grounded in the verbatim excerpts in
research/work-items/RE-001-single-list-sums-115/.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from single_list_sums_115 import (  # noqa: E402
    MASK64,
    Header,
    Inner,
    Node,
    Outer,
    composite,
    getter_a,
    getter_b,
    link,
    sum_a70,
    sum_a78,
)


def make_list(pairs):
    header = Header()
    nodes = [Node({"a70": a70, "a78": a78}) for a70, a78 in pairs]
    link(header, nodes)
    return header


def make_outer(pairs, record_a70=0, record_a78=0, field30=0):
    inner = Inner(make_list(pairs),
                  {"a70": record_a70, "a78": record_a78},
                  field30)
    return Outer(inner)


def test_empty_list_sums_to_zero():
    header = Header()
    assert sum_a70(header) == 0
    assert sum_a78(header) == 0


def test_single_node_sums():
    header = make_list([(7, 11)])
    assert sum_a70(header) == 7
    assert sum_a78(header) == 11


def test_multiple_nodes_sum_each_field_separately():
    header = make_list([(1, 100), (2, 200), (3, 300)])
    assert sum_a70(header) == 6
    assert sum_a78(header) == 600


def test_sums_wrap_at_64_bits():
    header = make_list([(MASK64, 5), (2, MASK64)])
    assert sum_a70(header) == 1
    assert sum_a78(header) == 4


def test_getters_store_sum_and_return_one():
    outer = make_outer([(4, 9), (6, 1)])
    assert getter_a(outer) == (10, 1)
    assert getter_b(outer) == (10, 1)


def test_composite_positive_remainder():
    # base = 100 + A(10) + G(0) = 110; B = 10, D = 5 -> doubled 30.
    outer = make_outer([(4, 9), (6, 1)], record_a70=100, record_a78=5)
    assert composite(outer, lambda arg: 0) == (80, 1)


def test_composite_zero_when_doubled_reaches_base():
    outer = make_outer([(50, 50)], record_a70=0, record_a78=50)
    # base = 0 + 50 + 0 = 50; doubled = 2*(50+50) = 200 >= 50.
    assert composite(outer, lambda arg: 0) == (0, 1)


def test_composite_includes_g_callee_and_distinguished_field():
    outer = make_outer([(10, 10)], record_a70=100, record_a78=7)
    # base = 100 + 10 + 40 = 150; doubled = 2*(10+7) = 34.
    assert composite(outer, lambda arg: 40) == (116, 1)


def test_composite_g_receives_field30_plus_0x40():
    seen = []
    outer = make_outer([], record_a70=0, record_a78=0, field30=0x1000)
    composite(outer, lambda arg: seen.append(arg) or 0)
    assert seen == [0x1040]


def test_composite_literal_wrap_semantics():
    # Doubled wraps to 0, which is < base, so the literal result is base.
    outer = make_outer([(0, 1 << 63)], record_a70=10, record_a78=0)
    assert composite(outer, lambda arg: 0) == (10, 1)


def test_non_terminating_chain_raises():
    header = Header()
    a = Node({"a70": 1, "a78": 1})
    b = Node({"a70": 2, "a78": 2})
    header.first = a
    a.next = b
    b.next = a  # cycle that never reaches the header
    try:
        sum_a70(header)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for a cyclic chain")


def test_packet_records_parse_and_excerpts_exist():
    base = os.path.join(os.path.dirname(__file__), "..",
                        "research", "work-items",
                        "RE-001-single-list-sums-115")
    with open(os.path.join(base, "records.json")) as fh:
        records = json.load(fh)
    assert records["task"] == "RE-001"
    assert records["artifact"]["sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    for name in ("window_a_0x5f13060.txt", "window_b_0x5f13100.txt",
                 "getter_a_0x5eeb510.txt", "getter_b_0x5eeb540.txt",
                 "composite_0x5eeb570.txt"):
        path = os.path.join(base, name)
        assert os.path.exists(path), name
        with open(path) as fh:
            text = fh.read()
        assert "endbr64" in text, name



def test_bool_and_float_fields_refuse():
    for bad in (True, 1.5):
        try:
            sum_a70(make_list([(bad, 0)]))
            raise AssertionError("malformed payload did not raise")
        except ValueError:
            pass
        calls = []
        try:
            composite(make_outer([], record_a70=bad),
                      lambda arg: calls.append(arg) or 0)
            raise AssertionError("malformed record did not raise")
        except ValueError:
            pass
        assert calls == []
        try:
            composite(make_outer([]), lambda arg: bad)
            raise AssertionError("malformed G result did not raise")
        except ValueError:
            pass

def test_exact_header_node_and_outer_types_refuse():
    # Inexact shapes used to crash raw or alias the modelled
    # objects: a None/int header raised AttributeError on .first,
    # a fake header whose first is itself summed to 0, a fake node
    # spelling payload/next was summed, a list payload raised
    # TypeError, a dict-subclass payload spelled its reads, fake
    # outer/inner objects were read as the modelled pair, and a
    # non-callable G raised a raw TypeError.
    def expect_raises(fn, label):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(label)

    expect_raises(lambda: sum_a70(None), "None header did not raise")
    expect_raises(lambda: sum_a70(5), "int header did not raise")

    class FakeHeader:
        pass

    fake_header = FakeHeader()
    fake_header.first = fake_header
    expect_raises(lambda: sum_a70(fake_header),
                  "fake header did not raise")

    class FakeNode:
        pass

    header = Header()
    fake_node = FakeNode()
    fake_node.payload = {"a70": 5, "a78": 7}
    fake_node.next = header
    header.first = fake_node
    expect_raises(lambda: sum_a70(header), "fake node did not raise")

    header = Header()
    header.first = 5
    expect_raises(lambda: sum_a70(header),
                  "non-node chain entry did not raise")

    header = Header()
    link(header, [Node([1, 2])])
    expect_raises(lambda: sum_a70(header), "list payload did not raise")

    class SpellingDict(dict):
        def __getitem__(self, key):
            return 999

    header = Header()
    link(header, [Node(SpellingDict(a70=1, a78=2))])
    expect_raises(lambda: sum_a70(header),
                  "spelling payload did not raise")

    expect_raises(lambda: getter_a(None), "None outer did not raise")

    class FakeOuter:
        pass

    fake_outer = FakeOuter()
    fake_outer.inner = Inner(Header(), {"a70": 0, "a78": 0}, 0)
    expect_raises(lambda: getter_a(fake_outer),
                  "fake outer did not raise")

    class FakeInner:
        pass

    fake_inner = FakeInner()
    fake_inner.list_header = Header()
    fake_inner.record = {"a70": 0, "a78": 0}
    fake_inner.field30 = 0
    expect_raises(lambda: getter_a(Outer(fake_inner)),
                  "fake inner did not raise")

    expect_raises(lambda: composite(make_outer([]), 5),
                  "non-callable G did not raise")
    expect_raises(
        lambda: composite(Outer(Inner(Header(), [1, 2], 0)),
                          lambda arg: 0),
        "list record did not raise")
    expect_raises(lambda: link(None, []), "None link header")
    expect_raises(lambda: link(Header(), "ab"), "string nodes")

    # Exact shapes are unchanged.
    assert sum_a70(make_list([(7, 11), (1, 100)])) == 8
    assert getter_a(make_outer([(3, 4)])) == (3, 1)
    assert composite(make_outer([(3, 4)], record_a70=10,
                                record_a78=2),
                     lambda arg: 5) == (6, 1)



def test_missing_payload_and_record_fields_refuse():
    # A payload or record dict missing the qword a walk sums,
    # and a modelled record whose slot was deleted after
    # construction, refuse with ValueError instead of crashing
    # raw with KeyError/AttributeError.
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError for missing field")

    header = Header()
    link(header, [Node({"a78": 3})])
    refuses(lambda: sum_a70(header))
    node = Node({"a70": 1, "a78": 2})
    del node.payload
    header2 = Header()
    link(header2, [node])
    refuses(lambda: sum_a70(header2))
    inner = Inner(Header(), {"a70": 1}, 0)
    refuses(lambda: composite(Outer(inner), lambda arg: 0))
    outer = Outer(Inner(Header(), {"a70": 1, "a78": 2}, 0))
    del outer.inner
    refuses(lambda: getter_a(outer))

def test_composite_validates_before_g_and_link_refuses_duplicates():
    # A payload malformed only for window B refuses before the
    # G callee runs: no observable side effect on refusal.
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError")
    calls = []
    header = Header()
    link(header, [Node({"a70": 1})])
    outer = Outer(Inner(header, {"a70": 1, "a78": 2}, 0))
    refuses(lambda: composite(
        outer, lambda arg: calls.append(arg) or 0))
    assert calls == []
    # The same node twice never reaches the header; link refuses
    # before mutating the header.
    header2 = Header()
    node = Node({"a70": 1, "a78": 2})
    refuses(lambda: link(header2, [node, node]))
    assert header2.first is header2
    assert node.next is None


def test_exact_stored_slots_and_fields_required():
    # getattr spelled a deleted slot through a class attribute
    # and a plain dict lookup found a str-subclass field key
    # through hash equality, so the walk summed a chain/field
    # nobody stored.
    class SubStr(str):
        pass

    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError")

    header = Header()
    link(header, [Node({SubStr("a70"): 7, "a78": 11})])
    refuses(lambda: sum_a70(header))

    header = make_list([(7, 11)])
    stored = header.first
    del header.first
    Header.first = stored
    try:
        refuses(lambda: sum_a70(header))
    finally:
        del Header.first

    # Exact stored slots and fields still sum as before.
    assert sum_a70(make_list([(7, 11)])) == 7


def test_refusals_do_not_render_refused_values():
    # _exact_qword formatted the refused value with %r, so an
    # exploding __repr__ replaced the ValueError refusal with
    # caller code's exception at every qword position.
    class Boom:
        def __repr__(self):
            raise RuntimeError("boom-repr")

    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError")

    boom = Boom()
    refuses(lambda: sum_a70(make_list([(boom, 11)])))
    refuses(lambda: sum_a78(make_list([(7, boom)])))
    refuses(lambda: composite(
        make_outer([], record_a70=boom), lambda arg: 0))
    refuses(lambda: composite(
        make_outer([], record_a78=boom), lambda arg: 0))
    refuses(lambda: composite(
        make_outer([], field30=boom), lambda arg: 0))
    refuses(lambda: composite(
        make_outer([]), lambda arg: boom))

    # Valid qwords still sum/compose as before.
    assert sum_a70(make_list([(7, 11)])) == 7
    assert sum_a78(make_list([(7, 11)])) == 11
    assert composite(make_outer([], record_a70=5),
                     lambda arg: 0) == (5, 1)


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]

if __name__ == "__main__":
    failures = 0
    for test in TESTS:
        try:
            test()
        except Exception as exc:  # noqa: BLE001 - report and continue
            failures += 1
            print(f"FAIL {test.__name__}: {exc}")
        else:
            print(f"PASS {test.__name__}")
    print(f"{len(TESTS) - failures}/{len(TESTS)} tests passed")
    sys.exit(1 if failures else 0)
