"""Tests for the node #115 insert helper 0x5f90bb0 model.

Run with pytest, or directly with plain python3 (no pytest installed
on this VM): ``python3 tests/test_insert_helper_5f90bb0_115.py``
prints ``N tests passed`` on success.
"""

import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from insert_helper_5f90bb0_115 import (  # noqa: E402
    BB, SINGLE, insert, need_rehash, new_table, next_prime_above,
)

PACKET_DIR = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-insert-helper-5f90bb0-115"


def _list_keys(state):
    keys = []
    node = state["head"]
    while node is not None:
        keys.append(state["nodes"][node]["key"])
        node = state["nodes"][node]["next"]
    return keys


def test_first_insert_grows_and_links_as_head():
    st = new_table(1.0)
    node, inserted = insert(st, 5)
    assert inserted is True
    assert node == 0x10000
    assert st["element_count"] == 1
    assert st["bucket_count"] == 13
    assert st["next_resize"] == 13
    assert st["head"] == node
    assert st["buckets"][5] == BB
    assert all(slot is None for i, slot in enumerate(st["buckets"]) if i != 5)
    assert _list_keys(st) == [5]


def test_duplicate_returns_existing_node_and_changes_nothing():
    st = new_table(1.0)
    node, _ = insert(st, 5)
    before = copy.deepcopy(st)
    again, inserted = insert(st, 5)
    assert inserted is False
    assert again == node
    assert st == before


def test_growth_at_fourteenth_element():
    st = new_table(1.0)
    for key in range(13):
        insert(st, key)
    assert st["bucket_count"] == 13 and st["element_count"] == 13
    insert(st, 13)
    assert st["bucket_count"] == 29
    assert st["next_resize"] == 29
    assert st["element_count"] == 14
    for key in range(14):
        node, inserted = insert(st, key)
        assert inserted is False


def test_collision_chain_links_after_before_begin():
    st = new_table(1.0)
    insert(st, 3)
    insert(st, 16)  # 16 % 13 == 3
    assert _list_keys(st) == [16, 3]
    assert st["buckets"][3] == BB
    insert(st, 29)  # 29 % 13 == 3
    assert _list_keys(st) == [29, 16, 3]
    node, inserted = insert(st, 16)
    assert inserted is False
    assert st["nodes"][node]["key"] == 16


def test_case_b_updates_old_head_bucket_slot():
    st = new_table(1.0)
    first, _ = insert(st, 1)
    second, _ = insert(st, 2)  # bucket 2 empty: new list head
    assert st["head"] == second
    assert _list_keys(st) == [2, 1]
    assert st["buckets"][2] == BB
    assert st["buckets"][1] == second  # predecessor of key 1's node


def test_need_rehash_probed_points():
    def probe(mlf, nr, bkt, elt, ins=1):
        st = {"max_load_factor": mlf, "next_resize": nr}
        grow, count = need_rehash(st, bkt, elt, ins)
        return grow, count, st["next_resize"]

    assert probe(1.0, 0, 1, 0) == (True, 13, 13)
    assert probe(1.0, 0, 13, 13) == (True, 29, 29)
    assert probe(1.0, 7, 1, 1) == (False, 0, 7)      # under cached threshold
    assert probe(1.0, 3, 100, 50) == (False, 0, 100)  # min_bkts below count
    assert probe(0.25, 0, 31, 57) == (True, 241, 60)
    assert probe(1.0, 0, 2, 12) == (True, 17, 17)     # strict prime step
    assert probe(0.5, 0, 3, 1) == (True, 23, 11)


def test_zero_count_linear_scan():
    st = new_table(1.0)
    st["bucket_count"] = 13
    st["buckets"] = [None] * 13
    st["buckets_ptr"] = 0x10030
    st["alloc_next"] = 0x100A0
    # keys 5, 18, 31 all hash to bucket 5; list order 5, 18, 31
    st["nodes"] = {
        0x10000: {"next": 0x10010, "key": 5},
        0x10010: {"next": 0x10020, "key": 18},
        0x10020: {"next": None, "key": 31},
    }
    st["buckets"][5] = BB
    st["head"] = 0x10000
    st["element_count"] = 0  # forged: count disagrees with the list
    node, inserted = insert(st, 18)
    assert (node, inserted) == (0x10010, False)
    node, inserted = insert(st, 44)
    assert inserted is True
    assert st["element_count"] == 1  # 0 + 1, as the binary counts


def test_mlf_half_growth_shape():
    st = new_table(0.5)
    for key in range(25):
        insert(st, key)
    assert st["bucket_count"] == 97
    assert st["element_count"] == 25


def test_huge_keys():
    st = new_table(1.0)
    big = (1 << 64) - 1
    node, inserted = insert(st, big)
    assert inserted is True
    again, inserted = insert(st, big)
    assert (again, inserted) == (node, False)
    insert(st, 1 << 63)
    assert _list_keys(st)[0] == (1 << 63)  # newest empty-bucket head


def test_key_read_at_native_qword_width():
    # The key is the holder's first qword: a wide key inserts its
    # low qword, and the low qword then finds the same node.
    st = new_table(1.0)
    node, inserted = insert(st, (1 << 64) + 5)
    assert inserted is True
    assert _list_keys(st) == [5]
    again, inserted = insert(st, 5)
    assert (again, inserted) == (node, False)
    node, inserted = insert(st, -1)
    assert inserted is True
    again, inserted = insert(st, (1 << 64) - 1)
    assert (again, inserted) == (node, False)
    node, inserted = insert(st, 1 << 64)
    assert inserted is True
    assert 0 in _list_keys(st)


def test_packet_records_match_model():
    records = json.loads((PACKET_DIR / "records.json").read_text())
    assert records["task"] == "RE-001"
    assert records["artifact_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    starts = [w["start"] for w in records["windows"]]
    assert "0x5f90bb0" in starts and "0x5da04d0" in starts and "0x5f90b86" in starts
    assert records["census"]["0x5f90bb0"]["direct_calls"] == ["0x5f90f9c", "0x5f91217"]
    assert records["twin_comparison"]["window_bytes"] == 450


def test_packet_excerpts_present():
    body = (PACKET_DIR / "function_0x5f90bb0.txt").read_text()
    assert "5f90bb0:" in body and "63f0ef0" in body and "5f90d66" in body
    rehash = (PACKET_DIR / "function_0x5da04d0.txt").read_text()
    assert "5da04d0:" in rehash and "63f0a90" in rehash
    cleanup = (PACKET_DIR / "function_0x5f90b86.txt").read_text()
    assert "5f90b86:" in cleanup and "63f0d80" in cleanup


def test_stored_qword_and_next_node_preserve_duplicate():
    st = new_table()
    first, _ = insert(st, 5)
    second, _ = insert(st, 5 + st["bucket_count"])
    st["nodes"][first]["key"] += 1 << 64
    before = copy.deepcopy(st)
    assert insert(st, 5) == (first, False)
    assert st == before
    st["nodes"][second]["key"] -= 1 << 64
    assert insert(st, 5 + st["bucket_count"]) == (second, False)


def test_stored_key_during_bucket_start_and_rehash():
    st = new_table()
    first, _ = insert(st, 3)
    st["nodes"][first]["key"] -= 1 << 64
    node, _ = insert(st, 4)
    assert st["buckets"][3] == node
    for key in range(5, 19):
        insert(st, key)
    assert st["bucket_count"] > 13
    assert insert(st, 3) == (first, False)


def test_linear_comparison_reads_low_qword():
    st = new_table()
    first, _ = insert(st, (1 << 64) - 1)
    st["nodes"][first]["key"] = -1
    st["element_count"] = 0
    assert insert(st, -1) == (first, False)



def test_native_width_exactness():
    state = new_table()
    for make in (lambda: new_table(True),
                 lambda: need_rehash(state, True, 0, 1),
                 lambda: need_rehash(state, 1, 0.0, 1),
                 lambda: insert({**new_table(), "element_count": True}, 7)):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("accepted bool/float spelling")
    assert state["next_resize"] == 0
    # Bool key, non-finite/non-positive factor and a bool factor
    # stored in the table all refuse before any allocation.
    for bad_factor in (0.0, -1.0, float("nan"), float("inf")):
        try:
            new_table(bad_factor)
        except ValueError:
            pass
        else:
            raise AssertionError("bad max_load_factor accepted")
    state = new_table()
    before = (state["alloc_next"], dict(state["nodes"]),
              state["element_count"])
    for make in (lambda: insert(state, True),
                 lambda: insert({**new_table(),
                                 "max_load_factor": True}, 7)):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("bool key/factor accepted")
    assert (state["alloc_next"], state["nodes"],
            state["element_count"]) == before
    # size_t total wraps: (2**64-1) + 2 == 1 <= next_resize.
    state = new_table()
    state["next_resize"] = 5
    assert need_rehash(state, 1, (1 << 64) - 1, 2) == (False, 0)
    # bucket_count 0 refuses labelled, not ZeroDivisionError.
    try:
        insert({**new_table(), "bucket_count": 0, "element_count": 1}, 7)
    except ValueError:
        pass
    else:
        raise AssertionError("bucket_count 0 accepted")
    # alloc_next wraps at qword width instead of growing past it.
    state = new_table()
    state["alloc_next"] = (1 << 64) - 8
    insert(state, 7)
    assert state["alloc_next"] < (1 << 64)

def test_element_count_increment_wraps_at_qword_width():
    # The element count is the qword at +0x18, so inserting into a
    # table whose stored count is 2**64 - 1 wraps it to 0; it must
    # not be stored as 2**64, past the field width.
    state = new_table()
    state["element_count"] = (1 << 64) - 1
    state["next_resize"] = (1 << 64) - 1
    node, inserted = insert(state, 42)
    assert inserted is True
    assert state["nodes"][node]["key"] == 42
    assert state["element_count"] == 0


def test_malformed_state_refused_before_allocating():
    # A tuple/short buckets list, a non-dict nodes map, a dangling
    # or cyclic link and an alloc_next naming a live node used to
    # be discovered only after the new node was allocated (or hang
    # the find walk), leaving an orphan node behind. Each must now
    # refuse with ValueError and the state byte-for-byte unchanged.
    import copy as _copy
    cases = []
    st = new_table()
    st["buckets"] = (None,)
    cases.append(st)
    st = new_table()
    st["bucket_count"] = 13
    cases.append(st)
    st = new_table()
    st["nodes"] = []
    cases.append(st)
    st = new_table()
    insert(st, 5)
    st["head"] = 0x99999
    cases.append(st)
    st = new_table()
    node, _ = insert(st, 5)
    st["nodes"][node]["next"] = node
    cases.append(st)
    st = new_table()
    node, _ = insert(st, 5)
    st["alloc_next"] = node
    cases.append(st)
    st = new_table()
    del st["head"]
    cases.append(st)
    for state in cases:
        before = _copy.deepcopy(state)
        try:
            insert(state, 7)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed state accepted: %r"
                                 % (before,))
        assert state == before
    # A well-formed table still inserts.
    st = new_table()
    node, inserted = insert(st, 7)
    assert inserted is True and st["nodes"][node]["key"] == 7


def test_respelled_field_keys_refuse_before_mutating():
    class Resp(str):
        pass
    def respell(record, name):
        record[Resp(name)] = record.pop(name)
        return record
    import copy as _copy
    for name in ("nodes", "buckets", "buckets_ptr", "bucket_count",
                 "head", "element_count", "max_load_factor",
                 "next_resize", "alloc_next"):
        state = respell(new_table(), name)
        before = _copy.deepcopy(state)
        try:
            insert(state, 7)
        except (KeyError, ValueError):
            pass
        else:
            raise AssertionError("respelled %s accepted" % name)
        assert state == before
    for name in ("next", "key"):
        state = new_table()
        node, _ = insert(state, 5)
        respell(state["nodes"][node], name)
        before = _copy.deepcopy(state)
        try:
            insert(state, 7)
        except ValueError:
            pass
        else:
            raise AssertionError("respelled node %s accepted" % name)
        assert state == before
    for name in ("max_load_factor", "next_resize"):
        state = respell(new_table(), name)
        before = _copy.deepcopy(state)
        try:
            need_rehash(state, 1, 0, 1)
        except (KeyError, ValueError):
            pass
        else:
            raise AssertionError("respelled %s accepted" % name)
        assert state == before


def test_rehash_arithmetic_overflow_refused_before_allocating():
    # Growth arithmetic past the double/qword range used to crash
    # raw (OverflowError/KeyError/TypeError), wrap the growth
    # target modulo 2**64 (insert with max_load_factor=1e-300
    # "grew" to 2 buckets), store next_resize past its qword
    # width, or -- for a subnormal factor -- crash after the new
    # node was allocated, leaving an orphan. Each must now refuse
    # with ValueError and leave the state byte-for-byte unchanged.
    class DictSub(dict):
        pass

    for make in (lambda: new_table(10 ** 400),
                 lambda: need_rehash({}, 1, 0, 1),
                 lambda: need_rehash(None, 1, 0, 1),
                 lambda: need_rehash([], 1, 0, 1),
                 lambda: need_rehash(
                     DictSub(max_load_factor=1.0, next_resize=0),
                     1, 0, 1),
                 lambda: need_rehash(
                     {"max_load_factor": 1e308, "next_resize": 0},
                     100, 50, 1),
                 lambda: need_rehash(
                     {"max_load_factor": 1e308, "next_resize": 0},
                     0, 0, 1),
                 lambda: need_rehash(
                     {"max_load_factor": 1e-320, "next_resize": 0},
                     1, 0, 1),
                 lambda: next_prime_above(1 << 64),
                 lambda: next_prime_above((1 << 64) + 12),
                 lambda: next_prime_above(-1)):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("overflow spelling accepted")
    # A finite next_resize product wraps at qword width instead
    # of being stored wider than the field.
    state = {"max_load_factor": 3.0, "next_resize": 0}
    assert need_rehash(state, 1 << 63, 10, 1) == (False, 0)
    assert state["next_resize"] == 1 << 63
    for factor in (1e-300, 1e-320, 10 ** 400):
        state = new_table()
        state["max_load_factor"] = factor
        before = copy.deepcopy(state)
        try:
            insert(state, 7)
        except ValueError:
            pass
        else:
            raise AssertionError("bad factor insert accepted")
        assert state == before
    # Ordinary growth is unchanged.
    assert next_prime_above(12) == 13
    state = new_table(1.0)
    node, inserted = insert(state, 5)
    assert inserted is True and state["bucket_count"] == 13


def test_bb_collision_and_null_bucket_target_refused_atomically():
    # alloc_next == BB (0x10) would allocate a node aliasing the
    # before-begin sentinel; a live node at BB would also alias it;
    # and a non-None bucket slot whose successor is None used to
    # crash with raw KeyError(None) in insert() after overwriting
    # element_count/bucket_count.
    cases = []
    st = new_table()
    st["alloc_next"] = BB
    cases.append(st)
    st = new_table()
    st["nodes"] = {BB: {"next": None, "key": 1}}
    st["head"] = BB
    cases.append(st)
    st = new_table()
    st["element_count"] = 1
    st["buckets"][0] = BB  # head is None -> _slot_next(BB) is None
    cases.append(st)
    st = new_table()
    node, _ = insert(st, 5)
    # Tail node has next == None, so a bucket slot pointing to it
    # has a null first node.
    st["buckets"][0] = node
    cases.append(st)
    for state in cases:
        before = copy.deepcopy(state)
        try:
            insert(state, 13)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid BB/slot state accepted: %r" % (before,))
        assert state == before


TESTS = [
    test_bb_collision_and_null_bucket_target_refused_atomically,
    test_respelled_field_keys_refuse_before_mutating,
    test_stored_qword_and_next_node_preserve_duplicate,
    test_stored_key_during_bucket_start_and_rehash,
    test_linear_comparison_reads_low_qword,
    test_first_insert_grows_and_links_as_head,
    test_duplicate_returns_existing_node_and_changes_nothing,
    test_growth_at_fourteenth_element,
    test_collision_chain_links_after_before_begin,
    test_case_b_updates_old_head_bucket_slot,
    test_need_rehash_probed_points,
    test_zero_count_linear_scan,
    test_mlf_half_growth_shape,
    test_huge_keys,
    test_key_read_at_native_qword_width,
    test_packet_records_match_model,
    test_packet_excerpts_present,
    test_native_width_exactness,
    test_element_count_increment_wraps_at_qword_width,
    test_malformed_state_refused_before_allocating,
    test_rehash_arithmetic_overflow_refused_before_allocating,
]


def main():
    for test in TESTS:
        test()
    print("%d tests passed" % len(TESTS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
