"""Tests for the node #115 distinct-key sum 0x5f90da0 model.

Run with pytest, or directly with plain python3 (no pytest installed
on this VM): ``python3 tests/test_distinct_key_sum_115.py`` prints
``N tests passed`` on success.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from distinct_key_sum_115 import distinct_key_sum, value_of  # noqa: E402

PACKET_DIR = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-distinct-key-sum-115"


def _nodes(spec):
    """Build nodes/objects from a compact spec.

    spec: {node_id: (next_id, [(key, field10, ignored), ...])}.
    """
    nodes = {}
    objects = {}
    for node_id, (next_id, entries) in spec.items():
        objs = []
        for i, (key, field10, ignored) in enumerate(entries):
            obj_id = "%s/%d" % (node_id, i)
            objects[obj_id] = {"key": key, "field10": field10}
            objs.append({"obj": obj_id, "ignored": ignored})
        nodes[node_id] = {"next": next_id, "entries": objs}
    return nodes, objects


def test_self_loop_head_returns_zero():
    nodes, objects = _nodes({"h": ("h", [])})
    assert distinct_key_sum("h", nodes, objects) == 0


def test_single_entry_adds_field_plus_62():
    nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(7, 100, 999)])})
    assert distinct_key_sum("h", nodes, objects) == 162


def test_duplicate_key_within_node_skipped():
    nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(7, 100, 0), (7, 500, 0)])})
    assert distinct_key_sum("h", nodes, objects) == 162


def test_duplicate_key_across_nodes_skipped():
    nodes, objects = _nodes({
        "h": ("a", []),
        "a": ("b", [(7, 100, 0)]),
        "b": ("h", [(7, 500, 0), (8, 10, 0)]),
    })
    assert distinct_key_sum("h", nodes, objects) == 162 + 72


def test_empty_range_contributes_nothing():
    nodes, objects = _nodes({"h": ("a", []), "a": ("h", [])})
    assert distinct_key_sum("h", nodes, objects) == 0


def test_multiple_new_keys_sum():
    nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(1, 0, 0), (2, 1, 0), (3, 2, 0)])})
    assert distinct_key_sum("h", nodes, objects) == 62 + 63 + 64


def test_entry_second_qword_never_read():
    nodes1, objects1 = _nodes({"h": ("a", []), "a": ("h", [(7, 100, 0)])})
    nodes2, objects2 = _nodes({"h": ("a", []), "a": ("h", [(7, 100, 2 ** 63)])})
    assert distinct_key_sum("h", nodes1, objects1) == distinct_key_sum("h", nodes2, objects2) == 162


def test_64_bit_wrap():
    big = (1 << 64) - 10
    nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(7, big, 0), (8, 100, 0)])})
    assert distinct_key_sum("h", nodes, objects) == (big + 62 + 100 + 62) % (1 << 64)


def test_value_leaf_directly():
    assert value_of({"key": 0, "field10": 0}) == 62
    assert value_of({"key": 0, "field10": (1 << 64) - 1}) == 61


def test_missing_node_raises():
    nodes, objects = _nodes({"h": ("a", [])})
    try:
        distinct_key_sum("h", nodes, objects)
    except KeyError:
        return
    raise AssertionError("expected KeyError for a missing node")


def test_missing_object_raises():
    nodes = {"h": {"next": "a", "entries": []}, "a": {"next": "h", "entries": [{"obj": "ghost"}]}}
    try:
        distinct_key_sum("h", nodes, {})
    except KeyError:
        return
    raise AssertionError("expected KeyError for a missing object")


def test_non_returning_chain_raises():
    nodes, objects = _nodes({"h": ("a", []), "a": ("b", []), "b": ("a", [])})
    try:
        distinct_key_sum("h", nodes, objects)
    except ValueError:
        return
    raise AssertionError("expected ValueError for a non-returning chain")


def test_non_qword_key_or_field_rejected():
    # A float/bool key is not a qword: 1.0 and True would otherwise
    # collide with key 1 in the seen set, and a float field10
    # crashed with TypeError instead of the documented ValueError.
    for key, field10 in [(1.0, 0), (True, 0), ("1", 0), (1, 1.5), (1, True)]:
        nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(key, field10, 0)])})
        try:
            distinct_key_sum("h", nodes, objects)
        except ValueError:
            continue
        raise AssertionError("expected ValueError for key=%r field10=%r" % (key, field10))


class _SpellingQword(int):
    """An int subclass whose mask spells a different qword."""

    def __and__(self, other):
        return int.__and__(self, other) + 1


def test_subclass_key_or_field_rejected():
    # _u64 masked with the value's own __and__, so a subclass key
    # of 7 entered the seen set as 8 (a later genuine 8 was then
    # skipped as a duplicate) and a subclass field10 summed one
    # more than its face value. Exact ints only, like float/bool.
    for key, field10 in [(_SpellingQword(7), 0), (7, _SpellingQword(0))]:
        nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(key, field10, 0)])})
        try:
            distinct_key_sum("h", nodes, objects)
        except ValueError:
            continue
        raise AssertionError(
            "expected ValueError for key=%r field10=%r" % (key, field10)
        )
    try:
        value_of({"key": 0, "field10": _SpellingQword(0)})
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for subclass field10")


def test_key_and_field_read_at_qword_width():
    # Key 2**64 is the stored qword 0, so the second entry with
    # key 0 is a duplicate and contributes nothing.
    nodes, objects = _nodes({
        "h": ("a", []),
        "a": ("h", [(1 << 64, 100, 0), (0, 500, 0)]),
    })
    assert distinct_key_sum("h", nodes, objects) == 162
    # Key -1 is the stored qword 2**64 - 1, likewise a duplicate.
    nodes, objects = _nodes({
        "h": ("a", []),
        "a": ("h", [(-1, 100, 0), ((1 << 64) - 1, 500, 0)]),
    })
    assert distinct_key_sum("h", nodes, objects) == 162
    # field10 wraps at qword width before the leaf's +62.
    assert value_of({"key": 0, "field10": -1}) == 61
    assert value_of({"key": 0, "field10": (1 << 64) + 38}) == 100


def test_packet_records_match_model():
    records = json.loads((PACKET_DIR / "records.json").read_text())
    assert records["task"] == "RE-001"
    assert records["artifact_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    starts = [w["start"] for w in records["windows"]]
    assert "0x5f90da0" in starts and "0x5dd3570" in starts
    assert records["census"]["0x5f90da0"]["tail_jumps"] == ["0x5d8c9c8"]


def test_packet_excerpts_present():
    excerpt = (PACKET_DIR / "function_0x5f90da0.txt").read_text()
    assert "5f90da0:" in excerpt and "5f90f9c" in excerpt
    leaf = (PACKET_DIR / "function_0x5dd3570.txt").read_text()
    assert "5dd3570" in leaf



def test_node_and_object_pointers_at_qword_width():
    nodes = {
        0x1000: {"next": (1 << 64) + 0x2000, "entries": []},
        0x2000: {"next": (1 << 64) + 0x1000,
                 "entries": [{"obj": (1 << 64) + 0x3000},
                             {"obj": 0x3000}]},
    }
    objects = {0x3000: {"key": 7, "field10": 10}}
    # The duplicate entry (same masked object/key) contributes once.
    assert distinct_key_sum((1 << 64) + 0x1000, nodes, objects) == 72
    try:
        distinct_key_sum(0x1000,
                         {0x1000: {"next": 0x1000, "entries": []},
                          (1 << 64) + 0x1000: {"next": 0x1000,
                                               "entries": []}}, {})
        raise AssertionError("masked node collision did not raise")
    except ValueError:
        pass

def test_null_pointers_fault_instead_of_reading_null_records():
    # _ptr reads 0 / 2**64 as the null qword, but the walk then used
    # None as an ordinary map key: a record filed under address 0
    # was walked and summed as if the binary could dereference a
    # null head/next/entry object. It has no null guard -- each of
    # those reads faults, mirroring a missing node/object.
    cases = []
    for null in (None, 0, 1 << 64):
        # Null head, with a null-address node whose chain sums 72.
        cases.append((null,
                      {0: {"next": 0x1000, "entries": []},
                       0x1000: {"next": 0,
                                "entries": [{"obj": 0x3000}]}},
                      {0x3000: {"key": 7, "field10": 10}}))
        # Null next: only returning to head ends the walk.
        cases.append((0x1000,
                      {0x1000: {"next": null, "entries": []},
                       0: {"next": 0x1000,
                           "entries": [{"obj": 0x3000}]}},
                      {0x3000: {"key": 7, "field10": 10}}))
        # Null entry object, with an object filed under address 0.
        cases.append((0x1000,
                      {0x1000: {"next": 0x2000, "entries": []},
                       0x2000: {"next": 0x1000,
                                "entries": [{"obj": null}]}},
                      {0: {"key": 7, "field10": 10}}))
    for head, nodes, objects in cases:
        try:
            distinct_key_sum(head, nodes, objects)
        except KeyError:
            continue
        raise AssertionError(
            "expected KeyError for null pointer, head=%r" % (head,))


def test_inexact_maps_records_and_pointer_spellings_refuse():
    # A float pointer spelling hashes and compares equal to the
    # integer address it aliases (head=1.0 walked node 1), as does
    # an int subclass of the address; a non-dict map crashed raw
    # on .items(), a non-dict node, entry, or object record
    # crashed raw on its field read, and a dict or string entry
    # range iterated keys or characters into the entry read.
    # Inexact spellings refuse with ValueError instead, while
    # opaque string tokens keep working.
    class _Addr(int):
        pass

    nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(7, 100, 0)])})
    assert distinct_key_sum("h", nodes, objects) == 162
    bad_cases = [
        lambda: distinct_key_sum(1.0, {1: {"next": 1, "entries": []}}, {}),
        lambda: distinct_key_sum(_Addr(1), {1: {"next": 1, "entries": []}}, {}),
        lambda: distinct_key_sum("h", [], objects),
        lambda: distinct_key_sum("h", nodes, "x"),
        lambda: distinct_key_sum("h", {"h": ["a", []], "a": {"next": "h", "entries": []}}, objects),
        lambda: distinct_key_sum("h", {"h": {"next": "a", "entries": []},
                                       "a": {"next": "h", "entries": {0: {"obj": "a/0"}}}}, objects),
        lambda: distinct_key_sum("h", {"h": {"next": "a", "entries": []},
                                       "a": {"next": "h", "entries": "x"}}, objects),
        lambda: distinct_key_sum("h", {"h": {"next": "a", "entries": []},
                                       "a": {"next": "h", "entries": [["a/0"]]}}, objects),
        lambda: distinct_key_sum("h", nodes, {"a/0": [7, 100]}),
        lambda: distinct_key_sum("h", {"h": {"next": "a", "entries": []},
                                       "a": {"next": "h", "entries": [{"obj": 1.0}]}},
                                 {1: {"key": 7, "field10": 100}}),
        lambda: value_of([7, 100]),
    ]
    for bad in bad_cases:
        try:
            bad()
        except ValueError:
            continue
        raise AssertionError("expected ValueError for inexact spelling")



def test_reached_addresses_resolve_exactly_and_unreachable_stay_unread():
    # A complex or str-subclass token hashes/compares equal to
    # records it never named; only the reached address is
    # resolved (exact int/str/bytes by value, opaque tokens by
    # identity), so unreachable malformed or colliding keys
    # cannot refuse the walk, while a reached collision still
    # raises ValueError and a missing reached record keeps its
    # KeyError fault.
    class LyingStr(str):
        def __eq__(self, other):
            return True

        def __hash__(self):
            return hash("h")

    nodes = {"h": {"next": "n1", "entries": []},
             "n1": {"next": "h", "entries": [{"obj": "o1"}]}}
    objects = {"o1": {"key": 1, "field10": 10}}
    assert distinct_key_sum("h", nodes, objects) == 72
    # Unreachable colliding/malformed keys stay unread.
    noisy_nodes = dict(nodes)
    noisy_nodes[8192] = {"next": "h", "entries": []}
    noisy_nodes[8192 + 2 ** 64] = {"next": "h", "entries": []}
    noisy_nodes[True] = {"next": "h", "entries": []}
    assert distinct_key_sum("h", noisy_nodes, objects) == 72
    # A lying token does not spell return-to-head or a record.
    lying = {"h": {"next": LyingStr("n1"), "entries": []},
             "n1": {"next": "h", "entries": [{"obj": "o1"}]}}
    try:
        distinct_key_sum("h", lying, objects)
    except KeyError:
        pass
    else:
        raise AssertionError("lying token named a record")
    # A complex spelling does not dereference object 1: like the
    # float spelling it refuses with ValueError instead of naming
    # (or missing) a record by identity.
    try:
        distinct_key_sum(
            "h", {"h": {"next": "n1", "entries": []},
                  "n1": {"next": "h", "entries": [{"obj": 1 + 0j}]}},
            {1: {"key": 1, "field10": 10}})
    except ValueError:
        pass
    else:
        raise AssertionError("complex token aliased object 1")
    # Two spellings of a reached address still collide.
    try:
        distinct_key_sum(
            "h", {"h": {"next": 5, "entries": []},
                  5: {"next": "h", "entries": []},
                  5 + 2 ** 64: {"next": "h", "entries": []}}, {})
    except ValueError:
        pass
    else:
        raise AssertionError("reached collision not refused")


def test_respelled_field_keys_refuse_and_duplicate_field10_unread():
    class Resp(str):
        pass
    def respell(record, name):
        record[Resp(name)] = record.pop(name)
        return record
    def expect_refused(nodes, objects, what):
        try:
            distinct_key_sum("h", nodes, objects)
        except KeyError:
            pass
        else:
            raise AssertionError(what)
    nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(7, 100, 0)])})
    respell(nodes["h"], "next")
    expect_refused(nodes, objects, "respelled head next accepted")
    nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(7, 100, 0)])})
    respell(nodes["a"], "entries")
    expect_refused(nodes, objects, "respelled entries accepted")
    nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(7, 100, 0)])})
    respell(nodes["a"]["entries"][0], "obj")
    expect_refused(nodes, objects, "respelled entry obj accepted")
    nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(7, 100, 0)])})
    respell(objects["a/0"], "key")
    expect_refused(nodes, objects, "respelled object key accepted")
    nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(7, 100, 0)])})
    respell(objects["a/0"], "field10")
    expect_refused(nodes, objects, "respelled field10 accepted")
    # A duplicate key's field10 stays unread, respelled or not.
    nodes, objects = _nodes({"h": ("a", []),
                             "a": ("h", [(7, 100, 0), (7, 500, 0)])})
    respell(objects["a/1"], "field10")
    assert distinct_key_sum("h", nodes, objects) == 162

def test_none_record_does_not_hide_reached_collision():
    # A None record is a malformed record, not a missing one: it
    # must not hide a second spelling of the reached address
    # (the collision still refuses), and on its own it refuses
    # as a non-dict record instead of a missing-record KeyError.
    for nodes, objects in (
            ({"h": {"next": 5, "entries": []}, 5: None,
              5 + 2 ** 64: {"next": "h", "entries": []}}, {}),
            ({"h": {"next": "a", "entries": []},
              "a": {"next": "h", "entries": [{"obj": 5}]}},
             {5: None, 5 + 2 ** 64: {"key": 1, "field10": 10}})):
        try:
            distinct_key_sum("h", nodes, objects)
        except ValueError:
            pass
        else:
            raise AssertionError("None record hid reached collision")
    try:
        distinct_key_sum("h", {"h": None}, {})
    except ValueError:
        pass
    else:
        raise AssertionError("None record not refused as non-dict")



def test_decimal_fraction_complex_pointer_spellings_refuse():
    # Decimal/Fraction/complex spellings hash/compare equal to the
    # integer address they alias exactly as floats do, and a zero
    # spelling is not None: Decimal(0) head/next/entry-object used
    # to pass _ptr as a live token, reading a record filed under
    # that spelling instead of refusing like 0.0. A reached
    # integral Decimal/Fraction/complex map key likewise refuses.
    from decimal import Decimal
    from fractions import Fraction

    nodes, objects = _nodes({"h": ("a", []), "a": ("h", [(7, 100, 0)])})
    assert distinct_key_sum("h", nodes, objects) == 162
    bad_cases = [
        lambda bad=bad: distinct_key_sum(
            bad, {bad: {"next": bad, "entries": []}}, {})
        for bad in (Decimal(0), Fraction(0), complex(0),
                    Decimal(1), Fraction(1), 1 + 0j)
    ] + [
        lambda: distinct_key_sum(
            "h", {"h": {"next": Decimal(0), "entries": []}}, {}),
        lambda: distinct_key_sum(
            "h", {"h": {"next": "n1", "entries": []},
                  "n1": {"next": "h", "entries": [{"obj": Fraction(0)}]}},
            {}),
        lambda: distinct_key_sum(
            1, {Decimal(1): {"next": 1, "entries": []}}, {}),
        lambda: distinct_key_sum(
            1, {Fraction(1): {"next": 1, "entries": []}}, {}),
        lambda: distinct_key_sum(
            1, {1 + 0j: {"next": 1, "entries": []}}, {}),
    ]
    for bad in bad_cases:
        try:
            bad()
        except ValueError:
            continue
        raise AssertionError("numeric pointer spelling accepted")


TESTS = [
    test_none_record_does_not_hide_reached_collision,
    test_respelled_field_keys_refuse_and_duplicate_field10_unread,
    test_inexact_maps_records_and_pointer_spellings_refuse,
    test_reached_addresses_resolve_exactly_and_unreachable_stay_unread,
    test_self_loop_head_returns_zero,
    test_single_entry_adds_field_plus_62,
    test_duplicate_key_within_node_skipped,
    test_duplicate_key_across_nodes_skipped,
    test_empty_range_contributes_nothing,
    test_multiple_new_keys_sum,
    test_entry_second_qword_never_read,
    test_64_bit_wrap,
    test_value_leaf_directly,
    test_missing_node_raises,
    test_missing_object_raises,
    test_non_returning_chain_raises,
    test_non_qword_key_or_field_rejected,
    test_subclass_key_or_field_rejected,
    test_key_and_field_read_at_qword_width,
    test_packet_records_match_model,
    test_packet_excerpts_present,
    test_node_and_object_pointers_at_qword_width,
    test_null_pointers_fault_instead_of_reading_null_records,
    test_decimal_fraction_complex_pointer_spellings_refuse,
]


def test_pinned_constants_refused_0815():
    # LEAF_ADDEND rebound to 0 summed every leaf 62 short with no
    # refusal; MASK64 rebound to a 32-bit mask merged keys differing
    # only above bit 31 and wrapped the total at 32 bits; either name
    # deleted crashed raw. The names could be rebound or deleted
    # unchecked.
    import distinct_key_sum_115 as mod
    names = ('MASK64', 'LEAF_ADDEND')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.value_of({"field10": 0})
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
        mod.LEAF_ADDEND = 0
        try:
            refused()
        finally:
            mod.LEAF_ADDEND = saved['LEAF_ADDEND']
        del mod.MASK64
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.MASK64 == 0xffffffffffffffff
    assert mod.LEAF_ADDEND == 62
    assert mod.value_of({'field10': 0}) == 62

TESTS.append(test_pinned_constants_refused_0815)


def main():
    for test in TESTS:
        test()
    print("%d tests passed" % len(TESTS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
