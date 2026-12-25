"""Tests for the node #115 hash-table rehash (0x5f0e520).

RE-001 work item; packet research/work-items/RE-001-hash-rehash-115/.
Runs under pytest when installed, and under plain python3 via the
__main__ runner below (pytest is not installed on the analysis VM).

Hand-computed expectations below follow the window instruction by
instruction: bucket = hash % new_count; an occupied bucket splices
the node after the slot's before-node; an empty bucket makes the
node the new list head, stores the HEAD sentinel in the slot, and —
only when the node has a successor — rewrites the most recently
started bucket's slot (initially bucket 0) to the node, then updates
that index. The occupied path never updates the index.
"""

import json
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from hash_table_rehash_115 import (  # noqa: E402
    HEAD, BadAlloc, BadArrayNewLength, Node, Table, rehash)


def chain(head):
    out = []
    cur = head
    while cur is not None:
        out.append(cur.hash_code)
        cur = cur.next
    return out


def table_of(hashes, count=4, embedded=False):
    nodes = [Node(h) for h in hashes]
    for a, b in zip(nodes, nodes[1:]):
        a.next = b
    return Table([None] * count, count, nodes[0] if nodes else None,
                 embedded=embedded), nodes


def test_count_and_hash_read_at_qword_width():
    table, _ = table_of([1])
    try:
        rehash(table, -1)
    except BadArrayNewLength:
        pass
    else:
        raise AssertionError("expected BadArrayNewLength for -1")
    table, nodes = table_of([-1])
    rehash(table, 7)
    assert table.buckets[1] is HEAD
    assert all(s is None for i, s in enumerate(table.buckets) if i != 1)
    assert chain(table.head) == [-1]


def test_single_bucket_path_reverses_list():
    table, nodes = table_of([5, 9, 2])
    result = rehash(table, 1)
    assert result == {"freed_old_array": True, "bucket_count": 1,
                      "embedded": True}
    assert table.buckets == [HEAD]
    assert table.bucket_count == 1
    assert table.embedded is True
    # Every node lands in bucket 0; occupied splices after HEAD, so
    # the head order is the reverse of the arrival order.
    assert chain(table.head) == [2, 9, 5]


def test_distinct_buckets_and_prev_slot_rewrite():
    table, nodes = table_of([10, 19, 3])
    rehash(table, 8)
    # N1 (10 % 8 = 2): empty bucket, becomes head, slot[2] = HEAD,
    # no successor yet so no rewrite. N2 (19 % 8 = 3): empty bucket,
    # becomes head, slot[3] = HEAD, successor N1 exists so the most
    # recently started slot (2) is rewritten to N2. N3 (3 % 8 = 3):
    # occupied bucket, spliced after HEAD, becomes head.
    assert chain(table.head) == [3, 19, 10]
    assert table.buckets[2] is nodes[1]
    assert table.buckets[3] is HEAD
    assert all(s is None for i, s in enumerate(table.buckets)
               if i not in (2, 3))


def test_colliding_bucket_keeps_head_splice_order():
    table, nodes = table_of([8, 16, 24])
    rehash(table, 8)
    assert chain(table.head) == [24, 16, 8]
    assert table.buckets[0] is HEAD
    assert all(s is None for s in table.buckets[1:])


def test_empty_table_installs_empty_buckets():
    table, _ = table_of([])
    result = rehash(table, 5)
    assert result["freed_old_array"] is True
    assert table.buckets == [None] * 5
    assert table.bucket_count == 5
    assert table.head is None


def test_count_zero_empty_table_installs_zero_buckets():
    table, _ = table_of([])
    rehash(table, 0)
    assert table.buckets == []
    assert table.bucket_count == 0
    assert table.head is None


def test_count_zero_nonempty_table_faults_on_first_div():
    table, _ = table_of([7, 8])
    try:
        rehash(table, 0)
    except ZeroDivisionError:
        pass
    else:
        raise AssertionError("expected ZeroDivisionError")
    # The detach (head field zeroed) happens before the loop, and the
    # install happens after it, so the fault leaves the head detached
    # and the old buckets still installed.
    assert table.head is None
    assert table.bucket_count == 4


def test_count_guards():
    for count in (1 << 60, (1 << 61) - 1):
        table, _ = table_of([1])
        try:
            rehash(table, count)
        except BadAlloc:
            pass
        else:
            raise AssertionError("expected BadAlloc for %d" % count)
    for count in (1 << 61, (1 << 61) + 5, 1 << 62):
        table, _ = table_of([1])
        try:
            rehash(table, count)
        except BadArrayNewLength:
            pass
        else:
            raise AssertionError(
                "expected BadArrayNewLength for %d" % count)


def test_embedded_old_array_is_not_freed():
    table, _ = table_of([4], count=1, embedded=True)
    result = rehash(table, 4)
    assert result["freed_old_array"] is False
    assert table.embedded is False
    assert chain(table.head) == [4]
    assert table.buckets[0] is HEAD


def test_heap_old_array_is_freed():
    table, _ = table_of([4], count=1, embedded=False)
    result = rehash(table, 4)
    assert result["freed_old_array"] is True


def test_prev_index_not_updated_on_occupied_path():
    # Buckets: N1 -> bucket 1 (empty, prev becomes 1), N2 -> bucket
    # 1 again (occupied, prev stays 1), N3 -> bucket 2 (empty, has a
    # successor, so slot[1] — not slot[2] — is rewritten to N3).
    table, nodes = table_of([9, 17, 10])
    rehash(table, 8)
    assert chain(table.head) == [10, 17, 9]
    assert table.buckets[1] is nodes[2]
    assert table.buckets[2] is HEAD


def test_bad_hash_raises_before_detach_or_splice():
    table, nodes = table_of([10, 19])
    nodes[1].hash_code = 1.5
    try:
        rehash(table, 8)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for float hash")
    # Head still attached and no next field rewired: fixing the hash
    # and retrying rehashes the whole chain.
    assert table.head is nodes[0]
    assert nodes[0].next is nodes[1]
    assert table.bucket_count == 4
    nodes[1].hash_code = 19
    rehash(table, 8)
    assert chain(table.head) == [19, 10]


def test_hash_code_read_once_and_snapshotted():
    # The hash validated before the detach must be the hash bucketed
    # after it. A node whose hash_code changes between reads was
    # previously bucketed by the unvalidated second value (20 ->
    # bucket 4 below instead of 19 -> bucket 3), and a non-integer
    # second value crashed mid-loop with the chain already rewired.
    # The property sits on Node itself: rehash refuses subclasses.
    table, nodes = table_of([10, 0])
    changing = nodes[1]
    reads = []

    def hash_code(node):
        if node is not changing:
            return node.__dict__["hash_code"]
        reads.append(node)
        return 19 if len(reads) == 1 else 20

    with mock.patch.object(Node, "hash_code",
                           property(hash_code), create=True):
        rehash(table, 8)
    assert len(reads) == 1
    assert table.head is changing
    assert changing.next is nodes[0]
    assert table.buckets[3] is HEAD
    assert table.buckets[2] is changing
    assert table.buckets[4] is None


def test_bool_count_and_hash_rejected_before_mutation():
    table, nodes = table_of([3])
    for bad_count in (True, 1.0, "8"):
        try:
            rehash(table, bad_count)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for %r" % (bad_count,))
    assert table.head is nodes[0] and table.bucket_count == 4
    nodes[0].hash_code = True
    try:
        rehash(table, 8)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for bool hash")
    assert table.head is nodes[0]


def test_subclass_count_and_hash_rejected_before_mutation():
    # Exact ints only: an int subclass masks through its own __and__,
    # so the model would rehash at another count (or into another
    # bucket) than the qword the binary reads.
    class Spelling(int):
        def __and__(self, other):
            return int.__and__(self, other) - 1

    table, nodes = table_of([3])
    for bad_count in (Spelling(2), Spelling(1 << 61)):
        try:
            rehash(table, bad_count)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "expected ValueError for %r" % (bad_count,))
    assert table.head is nodes[0] and table.bucket_count == 4
    assert nodes[0].next is None
    nodes[0].hash_code = Spelling(5)
    try:
        rehash(table, 8)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for subclass hash")
    assert table.head is nodes[0]
    assert nodes[0].next is None
    # Genuine wide qwords still read at qword width.
    nodes[0].hash_code = (1 << 64) + 5
    rehash(table, 8)
    assert table.bucket_count == 8
    assert chain(table.head) == [(1 << 64) + 5]


def test_cyclic_list_raises_before_detach():
    table, nodes = table_of([1, 2])
    nodes[1].next = nodes[0]
    try:
        rehash(table, 8)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for cyclic list")
    assert table.head is nodes[0]
    assert nodes[0].next is nodes[1] and nodes[1].next is nodes[0]
    assert table.bucket_count == 4



def test_embedded_flag_must_be_exact_bool():
    for bad in (1, 0, "false", None, []):
        table, nodes = table_of([4], embedded=bad)
        try:
            rehash(table, 4)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for embedded=%r" % (bad,))
        # Rejected before detach/install: table untouched.
        assert table.head is nodes[0] and table.bucket_count == 4
        assert table.embedded is bad


def test_table_must_be_exact():
    class SubTable(Table):
        pass

    table = SubTable([None] * 4, 4, Node(4))
    try:
        rehash(table, 4)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for Table subclass")


def test_packet_checks():
    here = os.path.dirname(__file__)
    packet = os.path.join(here, "..", "research", "work-items",
                          "RE-001-hash-rehash-115", "records.json")
    records = json.load(open(packet))
    assert records["window"]["start"] == "0x5f0e520"
    assert records["window"]["end"] == "0x5f0e65d"
    assert records["window"]["artifact_sha256"] == (
        "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
    assert records["census"]["direct_calls"] == ["0x5f0e7e0"]
    assert records["lsda"]["address"] == "0x414a94"


def test_duck_node_rejected_before_detach():
    # A duck-typed node whose next setter drops assignments was
    # spliced on paper: rehash returned success while the chain
    # kept its old successor. Exact Node only, refused during
    # collection with the table untouched.
    class DuckNode:
        def __init__(self, hash_code, nxt):
            self.hash_code = hash_code
            self._next = nxt

        @property
        def next(self):
            return self._next

        @next.setter
        def next(self, value):
            pass  # the splice assignment is silently dropped

    tail = Node(1)
    head = DuckNode(0, tail)
    table = Table([None, None], 2, head)
    try:
        rehash(table, 4)
    except ValueError:
        pass
    else:
        raise AssertionError("duck node accepted")
    assert table.head is head
    assert table.bucket_count == 2
    assert head.next is tail and tail.next is None


def test_old_array_layout_must_be_exact():
    # The old buckets/count decide the sized delete[] of the old
    # array, but were never read: a str/dict/list-subclass buckets,
    # a bool/float count, a length disagreeing with the count, and
    # embedded=True over a multi-slot array all rehashed and
    # reported freed_old_array over an array that cannot exist (or
    # suppressed the free of a heap array). Refuse before detach,
    # install, or the allocation-failure field_0x28 restore.
    class Buckets(list):
        pass

    class Spelling(int):
        pass

    bad = [
        ("abcd", 4, False), ({}, 4, False),
        (Buckets([None] * 4), 4, False),
        ([None] * 4, True, False), ([None] * 4, 4.0, False),
        ([None] * 4, Spelling(4), False),
        ([None], 4, False), ([None] * 4, 2, False),
        ([None] * 4, 4, True), ([], 0, True),
    ]
    for buckets, count, embedded in bad:
        head = Node(4)
        table = Table(buckets, count, head, embedded=embedded,
                      field_0x28="saved")
        try:
            rehash(table, 1 << 61, saved_field_0x28="restored")
        except ValueError:
            pass
        else:
            raise AssertionError(
                "old layout accepted: %r/%r/%r"
                % (buckets, count, embedded))
        assert table.head is head and table.buckets is buckets
        assert table.bucket_count is count
        assert table.field_0x28 == "saved"
    # Genuine layouts still rehash, including a wide qword count
    # spelling and the embedded single slot; old slot contents
    # stay unread, as in-window.
    table = Table(["unread"] * 4, (1 << 64) + 4, Node(4))
    assert rehash(table, 4)["freed_old_array"] is True
    table, _ = table_of([4], count=1, embedded=True)
    assert rehash(table, 4)["freed_old_array"] is False



def test_refusals_do_not_repr_rejected_inputs():
    # Every refusal interpolated the rejected value with %r, so a
    # value whose __repr__ raises escaped as that error instead of
    # the model's ValueError, at all seven refusal sites.
    class Boom:
        def __repr__(self):
            raise RuntimeError("boom-repr")

    cases = [
        lambda: rehash(Boom(), 4),
        lambda: rehash(Table([None], 1, None, embedded=Boom()), 4),
        lambda: rehash(Table(Boom(), 1, None), 4),
        lambda: rehash(Table([None], Boom(), None), 4),
        lambda: rehash(Table([None], 1, None), Boom()),
        lambda: rehash(Table([None], 1, Boom()), 4),
        lambda: rehash(Table([None], 1, Node(Boom())), 4),
    ]
    for fn in cases:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError refusal")
    # Genuine path unchanged.
    table, _ = table_of([5, 9, 2])
    assert rehash(table, 4)["bucket_count"] == 4


def test_zero_qword_head_and_next_treated_as_null():
    for null_ptr in (0, 1 << 64):
        t_empty = Table([None] * 4, 4, null_ptr)
        res = rehash(t_empty, 2)
        assert res["bucket_count"] == 2 and t_empty.head is None
        n = Node(7, nxt=null_ptr)
        t_one = Table([None] * 4, 4, n)
        rehash(t_one, 3)
        assert t_one.head is n and n.next is None
    try:
        rehash(Table([None] * 4, 4, False), 2)
    except ValueError:
        pass
    else:
        raise AssertionError("bool head accepted")


def _run_all():
    fns = [(n, f) for n, f in sorted(globals().items())
           if n.startswith("test_") and callable(f)]
    for name, fn in fns:
        fn()
        print("ok", name)
    print("all %d tests passed" % len(fns))


if __name__ == "__main__":
    _run_all()
