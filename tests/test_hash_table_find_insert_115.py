"""Tests for the node #115 hash-table find-or-insert model.

Run under plain python3 (pytest is not installed on this VM):
    python3 tests/test_hash_table_find_insert_115.py

Hash values are injected: the window's hash call (0x61c34a0, seed
0x18d) is cited by contract in the packet, so the tests pin the
table mechanics for given hash codes, not the hash itself.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from hash_table_find_insert_115 import (  # noqa: E402
    HEAD, Table, find_or_insert)


def no_rehash(bucket_count, element_count, insertions):
    return False, bucket_count


def insert(table, key, hash_code, need=no_rehash, rehash=None):
    node, inserted = find_or_insert(table, key, hash_code, need, rehash)
    assert inserted
    return node


def lookup(table, key, hash_code):
    node, inserted = find_or_insert(table, key, hash_code, no_rehash)
    assert not inserted
    return node


def test_insert_into_empty_table_then_hit():
    table = Table(4)
    node = insert(table, b"alpha", 5)
    assert table.size == 1
    assert table.head is node
    assert table.buckets[1] is HEAD
    assert node.value == 0
    assert node.next is None
    found = lookup(table, b"alpha", 5)
    assert found is node
    assert table.size == 1  # a hit never increments the count


def test_value_slot_identity():
    table = Table(4)
    node = insert(table, b"alpha", 5)
    node.value = 42  # the caller writes through the returned address
    assert lookup(table, b"alpha", 5).value == 42


def test_same_bucket_second_insert_splices_after_head_marker():
    table = Table(4)
    first = insert(table, b"a", 5)   # bucket 1
    second = insert(table, b"b", 9)  # bucket 1, occupied slot
    assert table.head is second
    assert second.next is first
    assert table.buckets[1] is HEAD
    assert lookup(table, b"a", 5) is first
    assert lookup(table, b"b", 9) is second


def test_hash_collision_walks_past_on_key_mismatch():
    table = Table(4)
    first = insert(table, b"alpha", 5)
    second = insert(table, b"beta", 5)  # same hash, different key
    assert second.next is first  # spliced after the head marker
    assert lookup(table, b"alpha", 5) is first
    assert lookup(table, b"beta", 5) is second


def test_length_mismatch_is_not_a_hit():
    table = Table(4)
    first = insert(table, b"alpha", 5)
    # Same hash, key is a prefix: the length check rejects it first.
    second = insert(table, b"alph", 5)
    assert second is not first
    assert lookup(table, b"alpha", 5) is first
    assert lookup(table, b"alph", 5) is second


def test_full_64bit_hash_compare():
    table = Table(4)
    first = insert(table, b"alpha", 0x100000005)
    # The lookup hash is zero-extended to 0x5; the stored qword
    # 0x100000005 does not equal it, so this is a miss, not a hit.
    second = insert(table, b"alpha", 5)
    assert second is not first
    assert lookup(table, b"alpha", 0x100000005) is first
    assert lookup(table, b"alpha", 5) is second


def test_run_ends_at_next_node_of_another_bucket():
    table = Table(4)
    x = insert(table, b"x", 6)  # bucket 2
    y = insert(table, b"y", 5)  # bucket 1, empty slot, old head x
    assert table.head is y
    assert y.next is x
    assert table.buckets[2] is y  # old head's bucket slot rewritten
    assert table.buckets[1] is HEAD
    # Unknown bucket-1 key: walk y (miss), then x belongs to bucket
    # 2, so the run ends. The splice still goes after the bucket's
    # before-node (the head field), not after y: the new node
    # becomes the list head, and bucket 2's run (after y) is intact.
    new = insert(table, b"z", 9)  # bucket 1
    assert table.nodes_in_order() == [new, y, x]
    assert table.buckets[2] is y
    assert table.buckets[1] is HEAD
    assert lookup(table, b"z", 9) is new
    assert lookup(table, b"y", 5) is y
    assert lookup(table, b"x", 6) is x


def test_run_ends_at_null_next():
    table = Table(4)
    a = insert(table, b"a", 5)
    b = insert(table, b"b", 9)
    assert table.nodes_in_order() == [b, a]
    c = insert(table, b"c", 13)  # bucket 1, walks b, a, then null
    # The splice goes after the bucket's before-node (the head
    # field), so c becomes the new list head, ahead of b and a.
    assert table.nodes_in_order() == [c, b, a]
    assert c.next is b
    assert lookup(table, b"c", 13) is c


def test_empty_slot_same_bucket_old_head():
    # After a rebuild, the head node can sit in a bucket whose slot
    # is empty; inserting into that empty slot must rewrite the old
    # head's bucket slot first, then the new slot to the head field.
    table = Table(4)
    a = insert(table, b"a", 5)  # bucket 1
    calls = {"n": 0}

    def once(bucket_count, element_count, insertions):
        calls["n"] += 1
        if calls["n"] == 1:
            return True, 8
        return False, bucket_count

    b = insert(table, b"b", 9, need=once)  # bucket 1 under count 8
    # Rehash moved a to bucket 5; b's empty slot is bucket 1.
    assert table.buckets[5] is b
    assert table.buckets[1] is HEAD
    assert table.nodes_in_order() == [b, a]
    assert lookup(table, b"a", 5) is a
    assert lookup(table, b"b", 9) is b


def test_rehash_call_receives_saved_field_and_new_count():
    table = Table(4, field_0x28="saved-marker")
    insert(table, b"a", 5)
    insert(table, b"b", 6)
    seen = {}

    def recording_rehash(t, new_count, saved):
        seen["new_count"] = new_count
        seen["saved"] = saved
        from hash_table_find_insert_115 import _reference_rehash
        _reference_rehash(t, new_count)

    def need_once(bucket_count, element_count, insertions):
        return True, 8

    insert(table, b"c", 9, need=need_once, rehash=recording_rehash)
    assert seen == {"new_count": 8, "saved": "saved-marker"}
    assert lookup(table, b"a", 5).key == b"a"
    assert lookup(table, b"b", 6).key == b"b"
    assert lookup(table, b"c", 9).key == b"c"
    assert table.size == 3


def test_zero_bucket_count_faults_on_division():
    table = Table(0)
    try:
        find_or_insert(table, b"a", 5, no_rehash)
    except ZeroDivisionError:
        pass
    else:
        raise AssertionError("expected a division fault on count 0")


def test_allocation_failure_restores_pre_policy_state_then_retry_succeeds():
    from hash_table_rehash_115 import BadAlloc, BadArrayNewLength

    for count, error in ((1 << 60, BadAlloc), ((1 << 61) - 1, BadAlloc),
                         (1 << 61, BadArrayNewLength), (-1, BadArrayNewLength)):
        table = Table(4, field_0x28=37)
        first = insert(table, b"first", 5)
        second = insert(table, b"second", 9)
        slots = table.buckets
        before = slots.copy()

        def grow(buckets, size, add):
            assert (buckets, size, add) == (4, 2, 1)
            assert table.field_0x28 == 37
            table.field_0x28 = 81
            return True, count

        try:
            find_or_insert(table, b"third", 3, grow)
        except error:
            pass
        else:
            raise AssertionError("expected allocation failure")
        assert table.field_0x28 == 37
        assert table.buckets is slots and table.buckets == before
        assert table.bucket_count == 4 and table.size == 2
        assert table.nodes_in_order() == [second, first]

        count = 8
        third = insert(table, b"third", 3, need=grow)
        assert table.field_0x28 == 81
        assert table.bucket_count == 8 and table.size == 3
        for node in (first, second, third):
            assert lookup(table, node.key, node.hash_code) is node


def test_operator_new_failure_preserves_exception_and_restores_none():
    from unittest.mock import patch
    import hash_table_rehash_115

    table = Table(2, field_0x28=None)
    node = insert(table, b"a", 1)

    def grow(*args):
        table.field_0x28 = 4
        return True, 4

    failure = MemoryError("allocation failed")
    with patch.object(hash_table_rehash_115, "_allocate_buckets",
                      side_effect=failure) as allocate:
        try:
            find_or_insert(table, b"b", 2, grow)
        except MemoryError as exc:
            assert exc is failure
        else:
            raise AssertionError("expected the allocation exception")
        allocate.assert_called_once_with(4)
    assert table.field_0x28 is None
    assert table.size == 1 and table.head is node and node.next is None
    assert table.buckets == [None, HEAD]


def test_only_rehash_allocation_failure_restores_policy_state():
    table = Table(4, field_0x28=13)
    first = insert(table, b"a", 1)

    def policy_fails(*args):
        table.field_0x28 = 17
        raise MemoryError

    try:
        find_or_insert(table, b"b", 2, policy_fails)
    except MemoryError:
        pass
    else:
        raise AssertionError("expected policy exception")
    assert table.field_0x28 == 17 and table.head is first

    def zero_count(*args):
        table.field_0x28 = 23
        return True, 0

    try:
        find_or_insert(table, b"b", 2, zero_count)
    except ZeroDivisionError:
        pass
    else:
        raise AssertionError("expected division fault after detach")
    assert table.field_0x28 == 23
    assert table.head is None and table.size == 1 and table.bucket_count == 4


def test_snapshot_and_exception_paths_in_node_115():
    import hashlib
    from freeze_snapshot_115 import SHA256, TARGET, read_va

    data = TARGET.read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA256
    for va, expected in (
        (0x5f0e78a, "498b442428 4889442410 e857274e00"),  # save before policy
        (0x5f0e7d8, "488d542410 4c89e7 e83bfdffff"),     # &snapshot in RDX
        (0x5f0e541, "4989d4 48c1e83c 0f85d2000000"),     # R12 before guards
        (0x5f0e559, "e872284e00 4c89ea 31f6 4889c7 4989c4"),
        (0x5f0e620, "48c1eb3d 7405 e895284e00 e8a0284e00"),
        (0x5f0e63c, "498b0424 48894528 e827284e00"),     # restore and rethrow
        (0x414a94, "ff9b190111 39d701900201 a40205a90200 b802050000"),
        (0x414ab0, "ffff0110 35c5010000 b40251ee0300 fa03050000"),
    ):
        raw = bytes.fromhex(expected)
        assert read_va(data, va, len(raw)) == raw, hex(va)


def test_packet_checks():
    here = os.path.dirname(__file__)
    packet = os.path.join(here, "..", "research", "work-items",
                          "RE-001-hash-find-insert-115", "records.json")
    records = json.load(open(packet))
    assert records["window"]["start"] == "0x5f0e660"
    assert records["window"]["end"] == "0x5f0e85f"
    assert records["window"]["artifact_sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert records["census"]["direct_calls"] == ["0x5f0f052"]
    assert records["lsda"]["address"] == "0x414ab0"
    sites = [c["site"] for c in records["in_window_calls"]]
    assert "0x5f0e7e0" in sites  # the rehash callee call
    assert "0x5f0e695" in sites  # the hash call


def _run_all():
    fns = [(n, f) for n, f in sorted(globals().items())
           if n.startswith("test_") and callable(f)]
    for name, fn in fns:
        fn()
        print("ok", name)
    print("all %d tests passed" % len(fns))



def test_hash_and_size_read_at_qword_width():
    table = Table((1 << 64) + 4)
    assert len(table.buckets) == 4
    node = insert(table, b"alpha", (1 << 64) + 5)
    assert node.hash_code == 5
    again, inserted = find_or_insert(table, b"alpha", -((1 << 64) - 5),
                                     no_rehash)
    assert again is node and not inserted
    # Negative hash divides as its qword: (2**64 - 1) % 3 == 0.
    table = Table(3)
    node = insert(table, b"x", -1)
    assert node.hash_code == (1 << 64) - 1
    assert table.buckets[0] is HEAD
    # Bool hash / bool size on a miss refuse before any mutation;
    # size stays unread on a hit and wraps on insert.
    table = Table(4)
    node = insert(table, b"a", 5)
    table.size = True
    hit, inserted = find_or_insert(table, b"a", 5, no_rehash)
    assert hit is node and not inserted
    try:
        find_or_insert(table, b"b", 6, no_rehash)
        raise AssertionError("bool size did not raise")
    except ValueError:
        pass
    assert table.nodes_in_order() == [node]
    table.size = (1 << 64) - 1
    insert(table, b"b", 6)
    assert table.size == 0


def test_non_bytes_key_refused_before_insert():
    # The key record is a byte string: a str/list key never hits
    # the bytes node for the same logical key (it inserts a
    # duplicate), and a bytearray aliases the caller's buffer, so
    # mutating it after insert would rename the node in place.
    table = Table(4)
    node = insert(table, b"alpha", 5)
    for bad in ("alpha", bytearray(b"alpha"), [97], None):
        try:
            find_or_insert(table, bad, 5, no_rehash)
        except ValueError:
            pass
        else:
            raise AssertionError("non-bytes key accepted: %r" % (bad,))
    assert table.nodes_in_order() == [node]
    assert table.size == 1
    again, inserted = find_or_insert(table, b"alpha", 5, no_rehash)
    assert again is node and not inserted

def test_qwords_table_and_policy_pair_are_exact():
    class LyingInt(int):
        def __and__(self, other):
            return 1

        def __rand__(self, other):
            return 1

    # A lying int subclass masks to 1 through its own __and__, so
    # it must refuse instead of bucketing/comparing as 1.
    for fn in (lambda: Table(LyingInt(8)),
               lambda: find_or_insert(Table(4), b"a", LyingInt(8),
                                      no_rehash),
               lambda: find_or_insert(object(), b"a", 5, no_rehash),
               lambda: find_or_insert(Table(4), b"a", 5,
                                      lambda bc, ec, i: "ab"),
               lambda: find_or_insert(
                   Table(4), b"a", 5,
                   lambda bc, ec, i: ("false", bc))):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("inexact qword/table/policy accepted")
    table = Table(4)
    node = insert(table, b"alpha", 5)
    node.key = "alpha"  # mutated after insert: can never memcmp-hit
    try:
        find_or_insert(table, b"alpha", 5, no_rehash)
    except ValueError:
        pass
    else:
        raise AssertionError("mutated non-bytes node key accepted")
    node.key = b"alpha"
    again, inserted = find_or_insert(table, b"alpha", 5, no_rehash)
    assert again is node and not inserted


def test_default_rehash_rebuilds_this_modules_table():
    # The sibling callee takes only its own exact Table, while
    # this module's Table subclasses it: the default rehash path
    # must still rebuild (grow and shrink-to-embedded), not
    # refuse the insert with ValueError.
    table = Table(4)
    a = insert(table, b"a", 5)
    b = insert(table, b"b", 9, need=lambda bc, ec, i: (True, 8))
    assert table.bucket_count == 8 and table.size == 2
    assert table.embedded is False
    assert lookup(table, b"a", 5) is a
    assert lookup(table, b"b", 9) is b
    c = insert(table, b"c", 13, need=lambda bc, ec, i: (True, 1))
    assert table.bucket_count == 1 and table.size == 3
    assert table.embedded is True
    for key, hash_code, node in ((b"a", 5, a), (b"b", 9, b),
                                 (b"c", 13, c)):
        assert lookup(table, key, hash_code) is node

def test_default_rehash_preserves_node_identity():
    # The rehash callee takes only its own exact Node while this
    # module's nodes carry the key record: the bridge must rebuild
    # without swapping in foreign nodes, so identity, key, value
    # slot and later lookups all survive a grow and a shrink.
    table = Table(4)
    nodes = [insert(table, key, h) for key, h in
             ((b"a", 5), (b"b", 9), (b"c", 13))]
    nodes[0].value = 42
    insert(table, b"d", 17, need=lambda bc, ec, i: (True, 8))
    assert table.bucket_count == 8
    insert(table, b"e", 21, need=lambda bc, ec, i: (True, 1))
    assert table.bucket_count == 1 and table.embedded is True
    for node in nodes:
        assert lookup(table, node.key, node.hash_code) is node
    assert nodes[0].value == 42
    assert set(map(id, table.nodes_in_order())) >= set(map(id, nodes))


def test_post_policy_reloads_buckets_marker_and_size():
    # 0x5f0e7a0..0x5f0e7af reloads table.buckets and table.buckets[bucket]
    # after _M_need_rehash returns even when needed is False; 0x5f0e7c5
    # (addq $1, 0x18(%r12)) increments the current table.size rather than
    # the pre-policy snapshot.
    table = Table(4)
    pre = insert(table, b"pre", 6)  # bucket 2

    def mutate_no_rehash(bc, ec, ins):
        # Populate bucket 1 and update table.size before returning False.
        table.buckets[1] = pre
        table.size = 10
        return False, bc

    new = insert(table, b"new", 5, need=mutate_no_rehash)  # bucket 1
    assert pre.next is new
    assert table.buckets[1] is pre
    assert table.size == 11

    # Also reload table.size when rehash updates it.
    table2 = Table(4)

    def rehash_updates_size(t, new_count, saved):
        from hash_table_find_insert_115 import _reference_rehash
        _reference_rehash(t, new_count)
        t.size = 20

    insert(table2, b"k", 5,
           need=lambda bc, ec, i: (True, 8),
           rehash=rehash_updates_size)
    assert table2.size == 21

    # Post-policy / post-rehash non-list table.buckets must refuse cleanly
    # with ValueError rather than raising raw TypeError from len().
    for needed_val in (False, True):
        t_bad = Table(4)

        def corrupt_buckets_policy(bc, ec, ins, n=needed_val):
            if not n:
                t_bad.buckets = 123
            return n, 8

        def corrupt_buckets_rehash(t, new_count, saved):
            t.buckets = 123

        try:
            find_or_insert(t_bad, b"x", 5, corrupt_buckets_policy,
                           rehash=corrupt_buckets_rehash)
        except ValueError:
            pass
        else:
            raise AssertionError("corrupted buckets did not raise ValueError")


def test_zero_qword_bucket_head_and_next_treated_as_null():
    no_rehash = lambda b, n, ins: (False, 0)
    for null_ptr in (0, 1 << 64):
        t = Table(4)
        t.buckets = [null_ptr] * 4
        t.head = null_ptr
        n1, inserted = find_or_insert(t, b"k1", 5, no_rehash)
        assert inserted and n1.next is None and t.size == 1
        n1.next = null_ptr
        hit, ins2 = find_or_insert(t, b"k1", 5, no_rehash)
        assert not ins2 and hit is n1
        n2, ins3 = find_or_insert(t, b"k2", 5, no_rehash)
        assert ins3 and t.size == 2
        assert [x.key for x in t.nodes_in_order()] == [b"k2", b"k1"]
    t_bool = Table(4)
    t_bool.buckets[1] = False
    try:
        find_or_insert(t_bool, b"k", 5, no_rehash)
    except ValueError:
        pass
    else:
        raise AssertionError("bool bucket slot accepted")


def test_cyclic_same_bucket_chain_refused_not_hung():
    # nodes_in_order and the rehash bridge refuse a
    # non-terminating list; the bucket walk must too, instead
    # of spinning on a same-bucket cycle forever.
    table = Table(4)
    n1 = insert(table, b"a", 1)
    n2 = insert(table, b"b", 5)
    n1.next = n2  # cycle n2 -> n1 -> n2, both bucket 1
    try:
        find_or_insert(table, b"missing", 9, no_rehash)
    except ValueError:
        pass
    else:
        raise AssertionError("cyclic chain accepted")
    assert table.size == 2


if __name__ == "__main__":

    _run_all()
