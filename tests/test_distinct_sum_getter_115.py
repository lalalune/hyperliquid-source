"""Tests for the node #115 distinct-sum getter model.

Covers the distinct sum, the forwarding stub, and the getter end
to end, plus packet checks on
research/work-items/RE-001-distinct-sum-getter-115.
Runs under plain python3 (pytest is not installed on this VM):

  python3 tests/test_distinct_sum_getter_115.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from distinct_sum_getter_115 import (  # noqa: E402
    distinct_sum,
    distinct_sum_getter,
    forwarding_stub,
)

PACKET_DIR = Path(__file__).resolve().parents[1] / \
    "research" / "work-items" / "RE-001-distinct-sum-getter-115"


def node(count, groups):
    return {"count": count, "groups": groups}


def test_empty_chain_returns_zero():
    assert distinct_sum({"chain": []}) == 0


def test_single_group_distinct_keys_sum():
    head = {"chain": [node(1, [[(7, 10), (9, 20)]])]}
    assert distinct_sum(head) == 30


def test_duplicate_key_within_group_skipped():
    head = {"chain": [node(1, [[(7, 10), (7, 99), (9, 1)]])]}
    assert distinct_sum(head) == 11


def test_duplicate_key_across_groups_and_nodes_skipped():
    head = {"chain": [
        node(2, [[(7, 10)], [(7, 99), (8, 5)]]),
        node(1, [[(8, 50), (9, 3)]]),
    ]}
    assert distinct_sum(head) == 18


def test_zero_and_negative_count_nodes_skipped():
    head = {"chain": [
        node(0, [[(1, 100)]]),
        node(-2, [[(2, 200)]]),
        node(1, [[(3, 4)]]),
    ]}
    assert distinct_sum(head) == 4


def test_empty_group_contributes_nothing():
    head = {"chain": [node(2, [[], [(5, 8)]])]}
    assert distinct_sum(head) == 8


def test_only_first_count_groups_counted():
    head = {"chain": [node(1, [[(1, 7)], [(2, 100)]])]}
    assert distinct_sum(head) == 7


def test_64_bit_wrap():
    head = {"chain": [node(1, [[(1, (1 << 64) - 1), (2, 2)]])]}
    assert distinct_sum(head) == 1


def test_count_read_as_signed_32_bit():
    # The count is the signed 32-bit field at node + 0x50
    # (mov 0x50(%r14),%edx; test %edx,%edx; jle at 0x5f91092):
    # 0x80000000 is negative there, so the node is skipped, and
    # 2**32 + 1 reads back as 1, so only the first group counts.
    head = {"chain": [node(0x80000000, [[(1, 100)]])]}
    assert distinct_sum(head) == 0
    head = {"chain": [node(2 ** 32 + 1, [[(1, 7)], [(2, 100)]])]}
    assert distinct_sum(head) == 7
    head = {"chain": [node(-2 ** 32 + 1, [[(1, 7)]])]}
    assert distinct_sum(head) == 7


def test_key_read_as_unsigned_64_bit():
    # The key is the qword at element + 0x08, compared at full
    # 64-bit width (cmp 0x8(%rax),%rcx at 0x5f910f4): keys that
    # differ only above bit 63, or by sign representation, are
    # the same key, so the second occurrence contributes nothing.
    head = {"chain": [node(1, [[(7, 10), (7 + 2 ** 64, 99)]])]}
    assert distinct_sum(head) == 10
    head = {"chain": [node(1, [[(-1, 10), ((1 << 64) - 1, 99)]])]}
    assert distinct_sum(head) == 10


def test_count_beyond_modelled_groups_guard():
    # The native loop reads the first count groups; supplying fewer
    # must not silently return the prefix sum.
    for chain in (
        [node(2, [[(1, 10)]])],
        [node(1, [[(1, 10)]]), node(3, [[(2, 5)]])],
    ):
        try:
            distinct_sum({"chain": chain})
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError")
    # Controls: a non-positive count still skips its node, and the
    # guard reads count at signed 32-bit width (2**32 + 1 is one
    # group, so one supplied group is enough).
    assert distinct_sum({"chain": [node(0, [])]}) == 0
    assert distinct_sum({"chain": [node(2 ** 32 + 1, [[(1, 7)]])]}) == 7
    assert distinct_sum(
        {"chain": [node(2, [[(1, 10)], [(1, 99), (2, 5)]])]}) == 15


def test_non_integer_count_key_value_rejected():
    for bad in (True, 1.0, "1"):
        for head in ({"chain": [node(bad, [[(1, 7)]])]},
                     {"chain": [node(1, [[(bad, 7)]])]},
                     {"chain": [node(1, [[(1, bad)]])]}):
            try:
                distinct_sum(head)
            except ValueError:
                pass
            else:
                raise AssertionError("non-integer field accepted: %r" % (bad,))


def test_duplicate_value_unread_and_wrapping_preserved():
    # A duplicate key contributes nothing; its value is never added,
    # so a malformed duplicate value stays unread.
    assert distinct_sum({"chain": [node(1, [[(1, 7), (1, "x")]])]}) == 7
    assert distinct_sum({"chain": [node(1, [[(2 ** 64 + 1, 2 ** 64 + 5),
                                              (1, 99), (2, -1)]])]}) == 4


def test_stub_forwards_distinct_sum():
    member = {"field28": {"chain": [node(1, [[(4, 3), (4, 9)]])]}}
    assert forwarding_stub(member) == 3


def test_getter_end_to_end_stores_and_returns_one():
    outer = {"field788": {"field28": {"chain": [
        node(1, [[(1, 9), (2, 1)]])]}}}
    out = [None]
    assert distinct_sum_getter(outer, out) == 1
    assert out[0] == 10


def test_getter_reads_field788_then_field28():
    outer = {"field788": {"field28": {"chain": []}}}
    out = [None]
    assert distinct_sum_getter(outer, out) == 1
    assert out[0] == 0


def test_missing_field_raises():
    try:
        distinct_sum_getter({"field788": {}}, [None])
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError for a missing field")


def test_packet_records():
    records = json.loads((PACKET_DIR / "records.json").read_text())
    assert records["task_id"] == "RE-001"
    starts = [w["start"] for w in records["windows"]]
    assert starts == ["0x5eeb630", "0x5d8c9b0", "0x5f91010"]
    # Semantic records only: no per-instruction mnemonic list.
    assert "instructions" not in records
    assert "mnemonics" not in records
    for name in ("function_0x5eeb630.txt", "function_0x5d8c9b0.txt",
                 "function_0x5f91010.txt"):
        assert (PACKET_DIR / name).exists()


def test_getter_refuses_non_list_out_before_storing():
    # out is the documented one-element list mirroring the rsi
    # store pointer: a dict would silently take the store at
    # key 0 and the getter would still return 1, exactly the
    # aliasing the sibling group-sum getter refuses.
    outer = {"field788": {"field28": {"chain": [
        node(1, [[(1, 9), (2, 1)]])]}}}
    for bad in ({}, [], [None, None], (None,), "x"):
        try:
            distinct_sum_getter(outer, bad)
        except ValueError:
            pass
        else:
            raise AssertionError("bad out accepted: %r" % (bad,))
    out = [None]
    assert distinct_sum_getter(outer, out) == 1
    assert out[0] == 10

def test_inexact_shapes_refuse():
    # The head, node, member and outer records are plain dicts
    # and the chain, group table and groups are plain lists: a
    # list head crashed raw, an object spelling node fields
    # with __getitem__ was walked as a node, a dict group
    # iterated its keys as (key, value) pairs, a list pair was
    # walked as the documented tuple, and dict/list subclasses
    # spelled their reads. Inexact shapes refuse with
    # ValueError, while a skipped node's groups, groups past
    # the count, and a duplicate key's value stay unread.
    class SubDict(dict):
        pass

    class SubList(list):
        pass

    class FakeNode:
        def __getitem__(self, key):
            return {"count": 1, "groups": [[(7, 10)]]}[key]

    assert distinct_sum({"chain": [node(0, "junk")]}) == 0
    assert distinct_sum({"chain": [node(1, [[(1, 7)], "junk"])]}) == 7
    assert distinct_sum({"chain": [node(1, [[(1, 7), (1, "x")]])]}) == 7
    for bad in (
        lambda: distinct_sum([]),
        lambda: distinct_sum(SubDict(chain=[])),
        lambda: distinct_sum({"chain": {0: node(1, [[(7, 10)]])}}),
        lambda: distinct_sum({"chain": "x"}),
        lambda: distinct_sum({"chain": SubList([])}),
        lambda: distinct_sum({"chain": [FakeNode()]}),
        lambda: distinct_sum({"chain": [[]]}),
        lambda: distinct_sum({"chain": [node(1, {0: [(7, 10)]})]}),
        lambda: distinct_sum({"chain": [node(1, "ab")]}),
        lambda: distinct_sum({"chain": [node(1, [{(7, 10): 1}])]}),
        lambda: distinct_sum({"chain": [node(1, [[[7, 10]]])]}),
        lambda: distinct_sum({"chain": [node(1, [[(7, 10, 1)]])]}),
        lambda: forwarding_stub([]),
        lambda: distinct_sum_getter([], [None]),
        lambda: distinct_sum_getter({"field788": []}, [None]),
    ):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("inexact shape accepted")


def test_respelled_field_keys_refuse_and_skipped_groups_unread():
    class Resp(str):
        pass
    def respell(record, name):
        record[Resp(name)] = record.pop(name)
        return record
    cases = [
        lambda: distinct_sum(respell({"chain": []}, "chain")),
        lambda: distinct_sum({"chain": [
            respell(node(1, [[(7, 10)]]), "count")]}),
        lambda: distinct_sum({"chain": [
            respell(node(1, [[(7, 10)]]), "groups")]}),
        lambda: forwarding_stub(respell({"field28": {"chain": []}},
                                        "field28")),
    ]
    for bad in cases:
        try:
            bad()
        except KeyError:
            pass
        else:
            raise AssertionError("respelled field key accepted")
    out = [None]
    try:
        distinct_sum_getter(respell({"field788": {"field28":
                                                  {"chain": []}}},
                                    "field788"), out)
    except KeyError:
        pass
    else:
        raise AssertionError("respelled field788 accepted")
    assert out == [None]
    # A skipped node's groups stay unread, respelled or not.
    head = {"chain": [respell(node(0, [[(1, 100)]]), "groups"),
                      node(1, [[(3, 4)]])]}
    assert distinct_sum(head) == 4

def test_pinned_constants_refused_0815():
    # MASK64 rebound to a 32-bit mask merged element keys differing only
    # above bit 31, so the second value was skipped as a duplicate and
    # the total wrapped at 32 bits; deleted, the sum crashed raw. The
    # name could be rebound or deleted unchecked.
    import distinct_sum_getter_115 as mod
    names = ('MASK64')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.distinct_sum({"chain": []})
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
        mod.MASK64 = 0xffffffff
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
    assert mod.MASK64 == 0xffffffffffffffff
    assert mod.distinct_sum({'chain': []}) == 0


def main():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
    print("%d tests passed" % len(tests))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
