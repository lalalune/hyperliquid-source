"""Tests for tools/composite_teardown_5a350_115.py.

Each test drives the model end to end: holder state in, ordered
observable-effect trace out. Pytest is not installed on this VM,
so the packet's verify.py invokes these functions directly.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from composite_teardown_5a350_115 import (
    PLT_DELETE,
    PLT_MEMSET,
    Holder,
    Record,
    destruct,
)


def _empty_chunk():
    return [Record() for _ in range(8)]


def _full_holder():
    # Three chunks; the map holds count 3. The middle chunk is the
    # only one phase 1 tears down; phases 2 and 3 cover the first
    # and last chunks' live records; phase 4 frees all three
    # chunk blocks plus the map.
    chunks = {
        0x9000: _empty_chunk(),
        0x9100: _empty_chunk(),
        0x9200: _empty_chunk(),
    }
    chunks[0x9100][0] = Record(nodes=["m1"], buf_begin=0xA000,
                               buf_count=2)
    records = {
        0xB000: Record(nodes=["a1"], buf_begin=0xC000, buf_count=1),
        0xB040: Record(),
        0xD000: Record(buf_begin=0xE000, buf_count=3),
        0xD040: Record(),
    }
    return Holder(
        chunk_ptr=0x8000, chunk_count=3,
        rec_a_begin=0xB000, rec_a_end=0xB080,
        chunk_begin=0x8000, chunk_end=0x8010,
        rec_c_end=0xD080, rec_c_begin=0xD000,
        chunk_ptrs=[0x9000, 0x9100, 0x9200],
        chunks=chunks, records=records)


def test_full_holder_phase_order():
    trace = destruct(_full_holder())
    kinds = [t[0] for t in trace]
    expected = (
        # Phase 1: the middle chunk's eight records (the first
        # record carries a node and a heap buffer).
        ["free_node", "memset", "zero", "zero", "free_buffer"]
        + ["memset", "zero", "zero", "free_buffer"] * 7
        # Phase 2: the first chunk's two live records.
        + ["free_node", "memset", "zero", "zero", "free_buffer"]
        + ["memset", "zero", "zero", "free_buffer"]
        # Phase 3: the last chunk's two live records.
        + ["memset", "zero", "zero", "free_buffer"] * 2
        # Phase 4: three chunk blocks, then the map (tail delete).
        + ["free_chunk"] * 3 + ["free_chunk_array_tail"])
    assert kinds == expected
    assert trace[0] == ("free_node", PLT_DELETE, 0x18, "m1")
    assert trace[1] == ("memset", PLT_MEMSET, 0xA000, 16)
    assert trace[4] == ("free_buffer", PLT_DELETE, 0xA000, 16)
    assert trace[-4:-1] == [
        ("free_chunk", PLT_DELETE, 0x9000, 0x200),
        ("free_chunk", PLT_DELETE, 0x9100, 0x200),
        ("free_chunk", PLT_DELETE, 0x9200, 0x200),
    ]
    assert trace[-1] == ("free_chunk_array_tail", PLT_DELETE, 0x8000, 24)


def test_single_chunk_uses_combined_range():
    # Start and finish share one chunk: phases 1 and 2 are
    # skipped and phase 3 walks [start_cur, finish_cur).
    holder = Holder(
        chunk_ptr=0x8000, chunk_count=1,
        rec_a_begin=0xB000, rec_a_end=0xB080,
        chunk_begin=0x8000, chunk_end=0x8000,
        rec_c_end=0xB080, rec_c_begin=0xB000,
        chunk_ptrs=[0x9000],
        chunks={0x9000: _empty_chunk()},
        records={
            0xB000: Record(nodes=["x"], buf_begin=0xC000,
                           buf_count=1),
            0xB040: Record(),
        })
    trace = destruct(holder)
    kinds = [t[0] for t in trace]
    assert kinds == (
        ["free_node", "memset", "zero", "zero", "free_buffer"]
        + ["memset", "zero", "zero", "free_buffer"]
        + ["free_chunk", "free_chunk_array_tail"])
    assert ("free_node", PLT_DELETE, 0x18, "x") in trace
    assert trace[-2] == ("free_chunk", PLT_DELETE, 0x9000, 0x200)
    assert trace[-1] == ("free_chunk_array_tail", PLT_DELETE, 0x8000, 8)


def test_null_map_pointer_returns_plainly():
    # A null chunk map still runs phases 1-3, then returns
    # without freeing any chunk block or the map.
    holder = Holder(
        chunk_ptr=None, chunk_count=2,
        rec_a_begin=0xB000, rec_a_end=0xB040,
        chunk_begin=0x8000, chunk_end=0x8008,
        rec_c_end=0xD040, rec_c_begin=0xD000,
        chunk_ptrs=[0x9000, 0x9100],
        chunks={0x9000: _empty_chunk(), 0x9100: _empty_chunk()},
        records={0xB000: Record(), 0xD000: Record()})
    trace = destruct(holder)
    kinds = [t[0] for t in trace]
    assert kinds == (
        ["memset", "zero", "zero", "free_buffer"] * 2 + ["return"])
    assert trace[-1] == ("return",)


def test_empty_deque_frees_only_chunk_and_map():
    # One chunk, no live records: phase 3 runs zero iterations,
    # phase 4 still frees the chunk block and the map.
    holder = Holder(
        chunk_ptr=0x8000, chunk_count=1,
        rec_a_begin=0xB000, rec_a_end=0xB000,
        chunk_begin=0x8000, chunk_end=0x8000,
        rec_c_end=0xB000, rec_c_begin=0xB000,
        chunk_ptrs=[0x9000],
        chunks={0x9000: _empty_chunk()},
        records={})
    trace = destruct(holder)
    assert trace == [
        ("free_chunk", PLT_DELETE, 0x9000, 0x200),
        ("free_chunk_array_tail", PLT_DELETE, 0x8000, 8),
    ]


def test_inline_record_buffer_memset_but_not_freed():
    # The middle chunk's first record sits at 0x9100, so its
    # inline storage is 0x9138: memset and zeroing still run,
    # but the buffer free is skipped.
    holder = _full_holder()
    holder.chunks[0x9100][0] = Record(buf_begin=0x9138, buf_count=2)
    trace = destruct(holder)
    assert ("memset", PLT_MEMSET, 0x9138, 16) in trace
    assert ("free_buffer", PLT_DELETE, 0x9138, 16) not in trace


def test_null_record_buffer_still_freed_with_size_zero():
    holder = _full_holder()
    holder.records[0xB000] = Record(buf_begin=None, buf_count=0)
    trace = destruct(holder)
    assert ("memset", PLT_MEMSET, None, 0) in trace
    assert ("free_buffer", PLT_DELETE, None, 0) in trace


def test_list_nodes_freed_in_order_before_buffer():
    holder = Holder(
        chunk_ptr=0x8000, chunk_count=1,
        rec_a_begin=0xB000, rec_a_end=0xB040,
        chunk_begin=0x8000, chunk_end=0x8000,
        rec_c_end=0xB040, rec_c_begin=0xB000,
        chunk_ptrs=[0x9000],
        chunks={0x9000: _empty_chunk()},
        records={0xB000: Record(nodes=["n1", "n2"],
                                buf_begin=0xC000, buf_count=1)})
    trace = destruct(holder)
    assert trace[:6] == [
        ("free_node", PLT_DELETE, 0x18, "n1"),
        ("free_node", PLT_DELETE, 0x18, "n2"),
        ("memset", PLT_MEMSET, 0xC000, 8),
        ("zero", "+0x20"),
        ("zero", "+0x18"),
        ("free_buffer", PLT_DELETE, 0xC000, 8),
    ]


def test_chunk_free_size_and_tail_count():
    trace = destruct(_full_holder())
    chunk_frees = [t for t in trace if t[0] == "free_chunk"]
    assert all(t[3] == 0x200 for t in chunk_frees)
    assert len(chunk_frees) == 3
    assert trace[-1] == ("free_chunk_array_tail", PLT_DELETE, 0x8000, 24)


def test_counts_read_at_qword_width():
    holder = _full_holder()
    holder.chunk_count = (1 << 61) + 3
    holder.chunks[0x9100][0] = Record(buf_begin=0xA000,
                                      buf_count=(1 << 61) + 2)
    trace = destruct(holder)
    # count * 8 wraps at qword width in memset/free and tail delete.
    assert ("memset", PLT_MEMSET, 0xA000, 16) in trace
    assert ("free_buffer", PLT_DELETE, 0xA000, 16) in trace
    assert trace[-1] == ("free_chunk_array_tail", PLT_DELETE, 0x8000, 24)
    holder = _full_holder()
    holder.chunk_count = True
    try:
        destruct(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("bool chunk_count accepted")


def test_wide_inline_buf_begin_is_inline():
    holder = _full_holder()
    holder.chunk_ptr = (1 << 64) + 0x8000
    # Middle chunk first record sits at 0x9100; inline is +0x38.
    holder.chunks[0x9100][0] = Record(
        buf_begin=(1 << 64) + 0x9138, buf_count=2)
    trace = destruct(holder)
    assert ("memset", PLT_MEMSET, 0x9138, 16) in trace
    assert not [t for t in trace
                if t[0] == "free_buffer" and t[2] == 0x9138]
    assert trace[-1][2] == 0x8000


def test_zero_map_address_skips_array_and_count():
    for null in (0, 1 << 64):
        holder = Holder(chunk_ptr=null, chunk_count=None, chunk_begin=0, chunk_end=0)
        assert destruct(holder) == [("return",)]


def test_exact_shapes_and_range_bounds():
    class MyInt(int):
        pass

    def refused(make):
        try:
            make()
        except ValueError:
            return
        raise AssertionError("malformed shape accepted")

    # Constructor shapes: containers must not alias dict keys,
    # string characters or generator exhaustion.
    refused(lambda: Record(nodes={"x": 1}))
    refused(lambda: Record(nodes="ab"))
    refused(lambda: Record(nodes=(node for node in ["a"])))
    refused(lambda: Record(nodes=[42]))
    refused(lambda: Record(buf_count=MyInt(1)))
    refused(lambda: Holder(chunk_ptrs={"a": 1}))
    refused(lambda: Holder(chunks=[(0x9100, [])]))
    refused(lambda: Holder(records=[(0xB000, Record())]))

    # Post-construction mutation is re-read exactly.
    holder = _full_holder()
    holder.records[0xB000].nodes = "ab"
    refused(lambda: destruct(holder))
    holder = _full_holder()
    holder.chunks[0x9100] = "abcdefgh"
    refused(lambda: destruct(holder))
    holder = _full_holder()
    holder.chunk_ptrs[0] = "junk"
    refused(lambda: destruct(holder))
    holder = _full_holder()
    holder.chunk_count = MyInt(3)
    refused(lambda: destruct(holder))

    # Ranges must land exactly on their end within the backing
    # store, instead of stepping past it.
    holder = _full_holder()
    holder.rec_a_end = 0xB020
    refused(lambda: destruct(holder))
    holder = _full_holder()
    holder.rec_a_begin, holder.rec_a_end = 0xB080, 0xB000
    refused(lambda: destruct(holder))
    holder = _full_holder()
    holder.chunk_end = 0x8014
    refused(lambda: destruct(holder))
    holder = _full_holder()
    del holder.records[0xB000]
    refused(lambda: destruct(holder))

    # Fields a phase never reads stay unread: the unused iterator
    # ends in the single-chunk case, and chunk slots/count under
    # a null map pointer.
    holder = Holder(
        chunk_ptr=0x8000, chunk_count=1,
        rec_a_begin=0xB000, rec_a_end="junk",
        chunk_begin=0x8000, chunk_end=0x8000,
        rec_c_end=0xB040, rec_c_begin="junk",
        chunk_ptrs=[0x9000], chunks={},
        records={0xB000: Record()})
    assert destruct(holder)[-1][0] == "free_chunk_array_tail"
    holder = Holder(
        chunk_ptr=None, chunk_count="junk",
        rec_a_begin=0xB000, rec_a_end=0xB040,
        chunk_begin=0x8000, chunk_end=0x8008,
        rec_c_end=0xD040, rec_c_begin=0xD000,
        chunk_ptrs=["junk", "junk"], chunks={},
        records={0xB000: Record(), 0xD000: Record()})
    assert destruct(holder)[-1] == ("return",)


def test_unsigned_chunk_bounds_preserve_both_live_ranges():
    # The begin slot lies above the end slot. The two JAE guards
    # skip their walks. The intervening JE still selects two ranges.
    h = Holder(chunk_ptr=0x7100, chunk_count=9,
               chunk_begin=0x8050, chunk_end=0x8000,
               rec_a_begin=0x1000, rec_a_end=0x1040,
               rec_c_begin=0x2000, rec_c_end=0x2040,
               records={0x1000: Record(["first"]), 0x2000: Record(["last"])})
    events = destruct(h)
    assert [e[-1] for e in events if e[0] == "free_node"] == ["first", "last"]
    assert not any(e[0] == "free_chunk" for e in events)
    assert events[-1] == ("free_chunk_array_tail", PLT_DELETE, 0x7100, 72)


def test_terminal_slot_wrap_skips_block_deletes_only():
    # end + 8 wraps to zero at 0x5d5a565, after the middle walk.
    h = _full_holder()
    h.chunk_begin, h.chunk_end = -24, -8
    events = destruct(h)
    assert sum(e[0] == "memset" for e in events) == 12
    assert not any(e[0] == "free_chunk" for e in events)
    assert events[-1] == ("free_chunk_array_tail", PLT_DELETE, 0x8000, 24)


def test_first_slot_wrap_reads_only_middle():
    # begin + 8 wraps to zero, below 8. begin itself is above 16.
    h = Holder(chunk_ptr=0x8000, chunk_count=3,
               chunk_begin=-8, chunk_end=8,
               chunk_ptrs=[None, 0x9100], chunks={0x9100: _empty_chunk()})
    events = destruct(h)
    assert sum(e[0] == "memset" for e in events) == 8
    assert not any(e[0] == "free_chunk" for e in events)
    assert events[-1] == ("free_chunk_array_tail", PLT_DELETE, 0x8000, 24)


def test_chunk_comparisons_use_unsigned_order_across_bit_63():
    h = _full_holder()
    h.chunk_begin, h.chunk_end = (1 << 63) - 8, (1 << 63) + 8
    assert destruct(h) == destruct(_full_holder())


def test_record_loop_stops_on_equality_across_wrap():
    # The record loop advances by 0x40 until equal, unlike the slot loops.
    h = Holder(rec_a_begin=-64, rec_c_end=64,
               records={(1 << 64) - 64: Record(["a"]), 0: Record(["b"])})
    assert [e[-1] for e in destruct(h) if e[0] == "free_node"] == ["a", "b"]


def test_middle_walk_refuses_missing_backing_after_first_slot_wrap():
    h = Holder(chunk_begin=-8, chunk_end=-8)
    try:
        destruct(h)
    except ValueError:
        return
    raise AssertionError("wrapped first slot requires backing before equality check")


def test_deleted_fields_refused():
    def refused(holder):
        try:
            destruct(holder)
        except ValueError:
            return
        raise AssertionError("deleted field accepted")

    for field in ("chunk_begin", "chunk_end", "chunk_ptr",
                  "chunk_ptrs", "chunks", "records",
                  "rec_a_begin", "rec_a_end",
                  "rec_c_begin", "rec_c_end", "chunk_count"):
        holder = _full_holder()
        delattr(holder, field)
        refused(holder)
    for field in ("nodes", "buf_begin", "buf_count"):
        holder = _full_holder()
        delattr(holder.records[0xB000], field)
        refused(holder)
    holder = Holder(
        chunk_ptr=0x8000, chunk_count=1,
        rec_a_begin=0xB000, rec_a_end=0xB040,
        chunk_begin=0x8000, chunk_end=0x8000,
        rec_c_end=0xB040, rec_c_begin=0xB000,
        chunk_ptrs=[0x9000], chunks={},
        records={0xB000: Record()})
    del holder.rec_a_end
    del holder.rec_c_begin
    assert destruct(holder)[-1][0] == "free_chunk_array_tail"
    holder = Holder(
        chunk_ptr=None, chunk_count=2,
        rec_a_begin=0xB000, rec_a_end=0xB040,
        chunk_begin=0x8000, chunk_end=0x8008,
        rec_c_end=0xD040, rec_c_begin=0xD000,
        chunk_ptrs=[0x9000, 0x9100],
        chunks={0x9000: _empty_chunk(), 0x9100: _empty_chunk()},
        records={0xB000: Record(), 0xD000: Record()})
    del holder.chunk_count
    assert destruct(holder)[-1] == ("return",)

# A str-subclass key hash-equal to a field name is not that
# field: respelled read fields refuse like deleted ones,
# while fields never read stay unread.
class _Resp(str):
    pass


def _respell(obj, field):
    obj.__dict__[_Resp(field)] = obj.__dict__.pop(field)


def test_respelled_fields_refused():
    def refused(holder):
        try:
            destruct(holder)
        except ValueError:
            return
        raise AssertionError("respelled field accepted")

    for field in ("chunk_begin", "chunk_end", "chunk_ptr",
                  "chunk_ptrs", "chunks", "records",
                  "rec_a_begin", "rec_a_end",
                  "rec_c_begin", "rec_c_end", "chunk_count"):
        holder = _full_holder()
        _respell(holder, field)
        refused(holder)
    for field in ("nodes", "buf_begin", "buf_count"):
        holder = _full_holder()
        _respell(holder.records[0xB000], field)
        refused(holder)
    holder = Holder(
        chunk_ptr=0x8000, chunk_count=1,
        rec_a_begin=0xB000, rec_a_end=0xB040,
        chunk_begin=0x8000, chunk_end=0x8000,
        rec_c_end=0xB040, rec_c_begin=0xB000,
        chunk_ptrs=[0x9000], chunks={},
        records={0xB000: Record()})
    _respell(holder, "rec_a_end")
    _respell(holder, "rec_c_begin")
    assert destruct(holder)[-1][0] == "free_chunk_array_tail"
    holder = Holder(
        chunk_ptr=None, chunk_count=2,
        rec_a_begin=0xB000, rec_a_end=0xB040,
        chunk_begin=0x8000, chunk_end=0x8008,
        rec_c_end=0xD040, rec_c_begin=0xD000,
        chunk_ptrs=[0x9000, 0x9100],
        chunks={0x9000: _empty_chunk(), 0x9100: _empty_chunk()},
        records={0xB000: Record(), 0xD000: Record()})
    _respell(holder, "chunk_count")
    assert destruct(holder)[-1] == ("return",)
    assert destruct(_full_holder())[-1][0] == "free_chunk_array_tail"


def test_address_keys_must_be_exact_ints():
    # The chunks/records maps are keyed by exact qword addresses:
    # a bool key aliases address 1 and an int-subclass key can
    # spell any address through __hash__/__eq__, so neither may
    # supply the chunk/record the walk computed. Keys the walk
    # never looks up stay unread.
    class Addr(int):
        def __new__(cls, value, target):
            obj = int.__new__(cls, value)
            obj.target = target
            return obj

        def __hash__(self):
            return hash(self.target)

        def __eq__(self, other):
            return other == self.target

    def refused(holder):
        try:
            destruct(holder)
        except ValueError:
            return
        raise AssertionError("non-exact address key accepted")

    refused(Holder(rec_a_begin=1, rec_c_end=0x41,
                   records={True: Record(["boolkey"])}))
    refused(Holder(rec_a_begin=0xB000, rec_c_end=0xB040,
                   records={Addr(0, 0xB000): Record(["subkey"])}))
    refused(Holder(
        chunk_begin=0x8000, chunk_end=0x8010,
        chunk_ptrs=[0x9000, 0x9100, 0x9200],
        chunks={Addr(0, 0x9100): _empty_chunk()},
        rec_a_begin=0xB000, rec_a_end=0xB000,
        rec_c_begin=0xD000, rec_c_end=0xD000))
    # Exact keys still resolve, and an unread lying key is ignored.
    holder = Holder(
        rec_a_begin=0xB000, rec_c_end=0xB040,
        records={0xB000: Record(["exact"]),
                 Addr(0, 0x9999): Record(["unread"])})
    assert [e[-1] for e in destruct(holder)
            if e[0] == "free_node"] == ["exact"]
