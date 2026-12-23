#!/usr/bin/env python3
"""Python model of node #115 routine 0x5d5a350 (FDE 0x5d5a350..0x5d5a6aa).

The routine is a composite teardown for a holder at rdi. It returns
nothing, pushes r15/r14/r13/r12/rbp/rbx, reserves 0x38 bytes of stack
and performs no canary check. The holder itself is never freed.

One 0x40-byte record is torn down the same way wherever it appears:
its 0x18-byte plain-node list at +0x18 is drained first (next pointer
at node +0x00 loaded before each sized delete of exactly 0x18 via
the _ZdlPvm PLT 0x63f0d80); then its buffer at +0x08 is memset to
zero over count * 8 bytes (count at +0x10) via the memset PLT
0x63f0a90; then +0x20 and +0x18 are zeroed; then, unless the buffer
begin equals the record's own inline storage at record + 0x38, the
buffer is freed by a sized delete of (begin, count * 8). The buffer
phase runs for every record, even for a null begin with count 0.
This destructor skips the flush reason at +0x00. SchedulePendingFlush
copies its dword at 0x5ddaeab and 0x5ddaecf. The record's remaining
0x38 bytes hold the column family to memtable ID map.

The four phases run in this fixed order:

1. Middle chunks: for each chunk pointer in [holder+0x28 + 8,
   holder+0x48), each pointed-to 0x200-byte chunk holds eight
   0x40-byte records, torn down in order. This phase runs only
   when the incremented qword is unsigned below the end slot.
2. First chunk's live records: records in [holder+0x10,
   holder+0x20), stepping 0x40. Runs only when the start and
   finish chunk pointers differ (holder+0x28 != holder+0x48);
   an empty range runs zero iterations.
3. Last chunk's live records: records in [holder+0x38,
   holder+0x30), stepping 0x40, when the start and finish chunk
   pointers differ. When they are the same chunk
   (holder+0x28 == holder+0x48), phase 2 is skipped and this
   phase instead walks records from holder+0x10 while not
   equal to holder+0x30, stepping 0x40.
4. Chunk blocks and pointer array: if holder+0x00 is null the
   routine returns plainly. Otherwise every 0x200-byte chunk
   pointed to by [holder+0x28, holder+0x48 + 8) is freed by a
   sized delete of exactly 0x200, and the routine tail-jumps to
   a sized delete of (holder+0x00, holder+0x08 * 8).

For an ordinary deque phase 1 stops before the last pointer and
phase 4 includes it. Both slot loops compare unsigned addresses
after the respective qword addition. The record loops test equality.

The source link and three caller sites identify the holder as
DBImpl::flush_queue_ at DBImpl + 0x1278. The deque layout matches
_M_map (+0x00, with size at +0x08), _M_start iterator
(_M_cur +0x10, _M_first +0x18, _M_last +0x20, _M_node +0x28)
and _M_finish iterator (_M_cur +0x30, _M_first +0x38,
_M_last +0x40, _M_node +0x48), with 0x200-byte buffers holding
eight 0x40-byte records — the libstdc++ deque buffer size for a
0x40-byte DBImpl::FlushRequest. See the flush-queue evidence
in RE-001-node115-teardown-widths.
"""

PLT_DELETE = 0x63F0D80
PLT_MEMSET = 0x63F0A90
RECORD_SIZE = 0x40
CHUNK_SIZE = 0x200
RECORDS_PER_CHUNK = CHUNK_SIZE // RECORD_SIZE
NODE_SIZE = 0x18
INLINE_DELTA = 0x38


MASK64 = (1 << 64) - 1

def _pinned(name, expected):
    # PLT_DELETE/PLT_MEMSET are the sized-delete and
    # memset PLT entries the trace stands for,
    # RECORD_SIZE/CHUNK_SIZE/RECORDS_PER_CHUNK the
    # 0x40 record stride, 0x200 chunk and its eight
    # records, NODE_SIZE the 0x18 node delete,
    # INLINE_DELTA the record+0x38 inline buffer
    # and MASK64 the qword mask: rebound, records
    # were stepped at another stride, a valid
    # eight-record chunk refused (or a short one
    # accepted), the inline buffer freed, or a
    # delete/memset spelled another target/size.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('PLT_DELETE', 0x63F0D80)
    _pinned('PLT_MEMSET', 0x63F0A90)
    _pinned('RECORD_SIZE', 0x40)
    _pinned('CHUNK_SIZE', 0x200)
    _pinned('RECORDS_PER_CHUNK', 8)
    _pinned('NODE_SIZE', 0x18)
    _pinned('INLINE_DELTA', 0x38)
    _pinned('MASK64', (1 << 64) - 1)




def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _address(name, value):
    """Read a pointer field: None is the null pointer, else a qword."""
    if value is None:
        return 0
    return _qword(name, value)


def _nodes(value):
    """Snapshot a record's node list exactly, tokens included."""
    if type(value) not in (list, tuple):
        raise ValueError("nodes is not a list/tuple")
    nodes = list(value)
    for node in nodes:
        if type(node) is not str or not node:
            raise ValueError("node is not a non-empty string")
    return nodes


def _snapshot_dict(name, value):
    if value is None:
        return {}
    if type(value) is not dict:
        raise ValueError("%s is not a dict" % name)
    return dict(value)


def _field(obj, name, label):
    """Read a modelled field, refusing a deleted slot.

    Construction validated the field once, but deleting it after
    construction used to crash the teardown with AttributeError
    instead of the ValueError every other malformed shape gets.
    Only fields on the arm actually read go through here, so a
    deleted unread slot stays unread.
    """
    state = object.__getattribute__(obj, "__dict__")
    # Only an exact str key is the documented field: a
    # str-subclass key hash-equal to the field name was found by
    # ``name in state`` / ``state[name]``, so the model read a
    # key that is not the documented field. Fields on arms that
    # never read them, and unrelated extra keys, stay unread.
    if type(state) is not dict or not any(
            type(key) is str and key == name for key in state):
        raise ValueError("%s is missing field %r" % (label, name))
    return state[name]


class Record:
    """One 0x40-byte record: a node list plus a counted buffer."""

    def __init__(self, nodes=(), buf_begin=None, buf_count=0):
        self.nodes = _nodes(nodes)
        if buf_begin is not None:
            _qword("buf_begin", buf_begin)
        _qword("buf_count", buf_count)
        self.buf_begin = buf_begin
        self.buf_count = buf_count


class Holder:
    """Minimal holder state the model observes.

    `chunk_ptrs` lists the chunk addresses stored in the pointer
    array, in array order, from `chunk_begin` to `chunk_end`
    inclusive. `chunks` maps each chunk address to its eight
    records. `records` maps every record address in the first
    chunk's live range, the last chunk's live range (and, when
    start and finish share one chunk, the single combined range)
    to its Record. Field roles in deque terms (inference): the
    pointer array at +0x00/+0x08 is the chunk map; `rec_a_begin`
    / `rec_a_end` are the start iterator's current and last
    pointers (+0x10/+0x20); `rec_c_begin` / `rec_c_end` are the
    finish iterator's first and current pointers (+0x38/+0x30);
    `chunk_begin` / `chunk_end` are the start and finish
    iterators' chunk pointers (+0x28/+0x48).
    """

    def __init__(self, chunk_ptr=None, chunk_count=0,
                 rec_a_begin=None, rec_a_end=None,
                 chunk_begin=None, chunk_end=None,
                 rec_c_end=None, rec_c_begin=None,
                 chunk_ptrs=(), chunks=None, records=None):
        self.chunk_ptr = chunk_ptr
        self.chunk_count = chunk_count
        self.rec_a_begin = rec_a_begin
        self.rec_a_end = rec_a_end
        self.chunk_begin = chunk_begin
        self.chunk_end = chunk_end
        self.rec_c_end = rec_c_end
        self.rec_c_begin = rec_c_begin
        if type(chunk_ptrs) not in (list, tuple):
            raise ValueError("chunk_ptrs is not a list/tuple")
        self.chunk_ptrs = list(chunk_ptrs)
        self.chunks = _snapshot_dict("chunks", chunks)
        self.records = _snapshot_dict("records", records)


def _steps(name, begin, end, step, limit):
    """Count whole steps from begin to end at qword width.

    A range that is not a whole number of steps, or that needs
    more steps than the backing store can supply, is refused
    arithmetically instead of being walked.
    """
    diff = (end - begin) & MASK64
    if diff % step:
        raise ValueError("%s range is not a whole number of steps"
                         % name)
    count = diff // step
    if count > limit:
        raise ValueError("%s range exceeds its backing store" % name)
    return count


def _plan_record(record, record_addr):
    """Validate one record exactly as read; return its plan."""
    if type(record) is not Record:
        raise ValueError("record is not a Record")
    nodes = _nodes(_field(record, "nodes", "record"))
    buf_size = (_qword("buf_count", _field(record, "buf_count", "record")) * 8) & MASK64
    buf_begin = _field(record, "buf_begin", "record")
    if buf_begin is not None:
        buf_begin = _qword("buf_begin", buf_begin)
    return (nodes, buf_begin, buf_size, record_addr)


def destruct(holder):
    """Return the ordered observable-effect trace for `holder`.

    Effects are tuples; a sized delete records its PLT target,
    the freed address and the size, not the freed bytes. Every
    input consumed by the trace is validated before the first effect.
    The native prologue loads both iterators. Only the bounds used by
    the selected record walk need backing in this model.
    """
    _pinned_constants()
    if type(holder) is not Holder:
        raise ValueError("holder is not a Holder")
    chunk_begin = _address("chunk_begin", _field(holder, "chunk_begin", "holder"))
    chunk_end = _address("chunk_end", _field(holder, "chunk_end", "holder"))
    chunk_ptr = _address("chunk_ptr", _field(holder, "chunk_ptr", "holder"))
    chunk_ptrs_value = _field(holder, "chunk_ptrs", "holder")
    if type(chunk_ptrs_value) not in (list, tuple):
        raise ValueError("chunk_ptrs is not a list/tuple")
    chunk_ptrs = list(chunk_ptrs_value)
    chunks = _snapshot_dict(
        "chunks", _field(holder, "chunks", "holder"))
    records = _snapshot_dict(
        "records", _field(holder, "records", "holder"))

    # 0x5d5a397 compares begin + 8 with end. 0x5d5a56e compares
    # begin with end + 8. Only the additions wrap before JAE.
    if (chunk_end - chunk_begin) % 8:
        raise ValueError("chunk range is not a whole number of steps")
    first_middle = (chunk_begin + 8) & MASK64
    after_last = (chunk_end + 8) & MASK64
    middle_count = max(0, chunk_end - first_middle) // 8
    free_count = max(0, after_last - chunk_begin) // 8 if chunk_ptr else 0
    needed = max(free_count, middle_count + 1 if middle_count else 0)
    if needed > len(chunk_ptrs):
        raise ValueError("chunk range exceeds chunk_ptrs")
    chunk_addrs = [_qword("chunk_ptrs[%d]" % index, chunk_ptrs[index])
                   for index in range(1, middle_count + 1)]
    free_addrs = [_qword("chunk_ptrs[%d]" % index, chunk_ptrs[index])
                  for index in range(free_count)]

    # Plan every record teardown, in phase order, before emitting.
    plan = []
    for chunk_addr in chunk_addrs:
        if chunk_addr not in chunks:
            raise ValueError("no chunk at %#x" % chunk_addr)
        chunk = chunks[chunk_addr]
        if type(chunk) not in (list, tuple) \
                or len(chunk) != RECORDS_PER_CHUNK:
            raise ValueError("a chunk holds exactly eight records")
        for index, record in enumerate(list(chunk)):
            plan.append(_plan_record(
                record,
                (chunk_addr + index * RECORD_SIZE) & MASK64))

    def plan_range(name, begin, end):
        count = _steps(name, begin, end, RECORD_SIZE, len(records))
        cursor = begin
        for _ in range(count):
            if cursor not in records:
                raise ValueError("no record at %#x" % cursor)
            plan.append(_plan_record(records[cursor], cursor))
            cursor = (cursor + RECORD_SIZE) & MASK64

    if chunk_begin != chunk_end:
        # Phase 2: the first chunk's live records.
        plan_range("rec_a",
                   _address("rec_a_begin", _field(holder, "rec_a_begin", "holder")),
                   _address("rec_a_end", _field(holder, "rec_a_end", "holder")))
        # Phase 3: the last chunk's live records.
        plan_range("rec_c",
                   _address("rec_c_begin", _field(holder, "rec_c_begin", "holder")),
                   _address("rec_c_end", _field(holder, "rec_c_end", "holder")))
    else:
        # 0x5d5a43f selects the combined range after the middle walk.
        # rec_a_end and rec_c_begin do not control this loop.
        plan_range("rec",
                   _address("rec_a_begin", _field(holder, "rec_a_begin", "holder")),
                   _address("rec_c_end", _field(holder, "rec_c_end", "holder")))

    tail_size = None
    if chunk_ptr:
        tail_size = (_qword("chunk_count", _field(holder, "chunk_count", "holder"))
                     * 8) & MASK64

    trace = []
    for nodes, buf_begin, buf_size, record_addr in plan:
        for node in nodes:
            trace.append(("free_node", PLT_DELETE, NODE_SIZE, node))
        trace.append(("memset", PLT_MEMSET, buf_begin, buf_size))
        trace.append(("zero", "+0x20"))
        trace.append(("zero", "+0x18"))
        if buf_begin != (record_addr + INLINE_DELTA) & MASK64:
            trace.append(("free_buffer", PLT_DELETE, buf_begin,
                          buf_size))
    # Phase 4: chunk blocks, then the pointer array (tail delete).
    if not chunk_ptr:
        trace.append(("return",))
        return trace
    for chunk_addr in free_addrs:
        trace.append(("free_chunk", PLT_DELETE, chunk_addr,
                      CHUNK_SIZE))
    trace.append(("free_chunk_array_tail", PLT_DELETE,
                  chunk_ptr, tail_size))
    return trace
