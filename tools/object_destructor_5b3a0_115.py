#!/usr/bin/env python3
"""Python model of node #115 routine 0x5d5b3a0 (FDE 0x5d5b3a0..0x5d5b4b7).

The routine destroys the RocksDB WalManager passed in rdi. It
returns nothing, pushes rbp/rbx, reserves 8 bytes of stack and
performs no canary check. Phases, in order:

1. Member at +0x160: if non-null, released via the shared-release
   helper 0x5d350c0 (contract pinned in the #2737 packet).
2. Always destroy the embedded cache mutex at +0x110 via
   0x60d5170. Of the low 32 bits of the pthread result only
   0, 16 and 110 allow the rest of the destructor to run.
3. List at +0xe8: every 0x18-byte plain node is freed by sized
   delete of exactly 0x18 via the _ZdlPvm PLT 0x63f0d80; the
   next pointer at node +0x00 is loaded before the free.
4. Buffer at +0xd8: memset(begin, 0, count * 8) via the memset
   PLT 0x63f0a90, where count is the qword at +0xe0; +0xf0 and
   +0xe8 are zeroed; unless begin equals the holder's own
   inline storage at +0x108, the buffer is freed by sized
   delete of (begin, count * 8).
5. Members at +0xd0, +0xc0, +0xb0, each in that order: if
   non-null, released via helper 0x5d350c0.
6. Sub-holder at +0x58: cleared by callee 0x5d5b300 (its list of
   0x50-byte two-string nodes is freed and its buffer zeroed,
   but its buffer is not freed there).
7. Buffer of the +0x58 sub-holder: begin at +0x58, count at
   +0x60; unless begin equals the sub-holder's own inline
   storage at +0x88, the buffer is freed by a tail jump to
   sized delete of (begin, count * 8).

The holder itself is never freed. See RE-001-node115-wal-manager-teardown.
"""

PLT_DELETE = 0x63F0D80
PLT_ABORT = 0x63F0BF0
PLT_MEMSET = 0x63F0A90
HELPER_RELEASE = 0x5D350C0
MEMBER_CALL = 0x60D5170
SUB_CLEAR = 0x5D5B300
NODE_SIZE = 0x18
INLINE_DELTA = 0x30


MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _field(obj, name, label):
    """Read a modelled field, refusing a deleted slot.

    A field deleted after construction used to crash destruct()
    with a raw AttributeError instead of the ValueError every
    other malformed spelling gets. Only the field actually read
    is checked, so an unread deleted slot stays unread.
    """
    # Only an exact str key in the instance dict is the stored
    # field: __getattribute__ also spelled a deleted slot through
    # a class attribute and found a str-subclass dict key through
    # hash equality, so destruct() traced releases/frees for a
    # member nobody stored under that name.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %s" % (label, name))


def _is_null_qword(value):
    # 0x5d5b3b4 / 0x5d5b452 / 0x5d5b463 / 0x5d5b474: test %rdi,%rdi treats 64-bit zero pointers as null.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _check_member(name, value):
    if not _is_null_qword(value) and (type(value) is not str or not value):
        raise ValueError("%s must be a non-empty string or None" % name)


class Holder:
    """Minimal WalManager state.

    member_110 remains a checked boolean for old input records. It
    cannot suppress the call on the embedded mutex, even when false.
    """

    def __init__(self, member_160=None, member_110=False, nodes=(),
                 buf_begin=None, buf_count=0, member_d0=None,
                 member_c0=None, member_b0=None, sub_buf_begin=None,
                 sub_buf_count=0):
        self.member_160 = member_160
        self.member_110 = member_110
        if type(nodes) is not list and type(nodes) is not tuple:
            raise ValueError("nodes must be a list or tuple")
        self.nodes = list(nodes)
        self.buf_begin = buf_begin
        self.buf_count = buf_count
        self.member_d0 = member_d0
        self.member_c0 = member_c0
        self.member_b0 = member_b0
        self.sub_buf_begin = sub_buf_begin
        self.sub_buf_count = sub_buf_count


def destruct(holder, inline_base=0x1000, *, mutex_result=0):
    """Return the ordered observable-effect trace for `holder`.

    `inline_base` stands for the holder address: the +0xd8
    buffer's inline storage is inline_base + 0x108 and the
    +0x58 sub-holder's inline storage is inline_base + 0x88.
    mutex_result supplies EAX from pthread_mutex_destroy. A terminal
    abort event summarizes the diagnostic path, assuming normal
    helper returns and an intact stack canary. Other helper internals
    are outside this trace. The model validates every input before
    emitting effects. Subclass and truthiness aliases are rejected.
    """
    if type(holder) is not Holder:
        raise ValueError("destruct takes a Holder")
    inline_base = _qword("inline_base", inline_base)
    # Snapshot every modelled field once, refusing a deleted slot
    # with ValueError before any effect is emitted.
    member_160 = _field(holder, "member_160", "Holder")
    member_d0 = _field(holder, "member_d0", "Holder")
    member_c0 = _field(holder, "member_c0", "Holder")
    member_b0 = _field(holder, "member_b0", "Holder")
    member_110 = _field(holder, "member_110", "Holder")
    nodes = _field(holder, "nodes", "Holder")
    buf_count = _field(holder, "buf_count", "Holder")
    buf_begin = _field(holder, "buf_begin", "Holder")
    sub_buf_begin = _field(holder, "sub_buf_begin", "Holder")
    sub_buf_count = _field(holder, "sub_buf_count", "Holder")
    _check_member("member_160", member_160)
    _check_member("member_d0", member_d0)
    _check_member("member_c0", member_c0)
    _check_member("member_b0", member_b0)
    if type(member_110) is not bool:
        raise ValueError("member_110 must be an exact bool")
    if type(nodes) is not list or any(
            type(node) is not str or not node for node in nodes):
        raise ValueError("nodes must be exact non-empty strings")
    buf_size = (_qword("buf_count", buf_count) * 8) & MASK64
    if buf_begin is not None:
        buf_begin = _qword("buf_begin", buf_begin)
    if sub_buf_begin is not None:
        sub_buf_begin = _qword("sub_buf_begin", sub_buf_begin)
    # The property map clear consumes the count even for inline buckets.
    # The outer routine also loads it at 0x5d5b492 before testing the pointer.
    sub_count = _qword("sub_buf_count", sub_buf_count)
    if not buf_begin and buf_size:
        # The buffer phase memsets through buf_begin before the
        # sized delete: a null begin (None, 0, or a wide zero
        # reading as null at qword width) with a nonzero byte
        # size is a memset through null, not a teardown trace
        # the routine can produce. The sub-buffer tail delete
        # is sized-delete only and keeps its pinned null arm.
        raise ValueError("null buffer begin with nonzero size")
    # The two buffers are distinct allocations: the same heap
    # begin in both slots was sized-deleted twice (free_buffer
    # then the tail delete), and a begin pointing at the other
    # buffer's inline storage freed memory inside the holder.
    # Only each buffer's own inline address is a non-heap begin;
    # each was checked against its own inline address only.
    buf_inline = (inline_base + 0x108) & MASK64
    sub_inline = (inline_base + 0x88) & MASK64
    if buf_begin and buf_begin == sub_inline:
        raise ValueError("buf_begin aliases sub-holder inline storage")
    if sub_buf_begin and sub_buf_begin == buf_inline:
        raise ValueError("sub_buf_begin aliases buffer inline storage")
    if buf_begin and buf_begin == sub_buf_begin:
        raise ValueError("aliased heap buffer in both slots")
    if type(mutex_result) is not int:
        raise ValueError("mutex_result must be an integer")
    result = mutex_result & 0xFFFFFFFF
    trace = []
    if not _is_null_qword(member_160):
        trace.append(("release", HELPER_RELEASE, "+0x160"))
    # The null branch for +0x160 rejoins at the address calculation
    # for this embedded member. Both paths call 0x60d5170 at 0x5d5b3c5.
    trace.append(("call", MEMBER_CALL, "+0x110"))
    if result not in (0, 16, 110):
        trace.append(("abort", PLT_ABORT, result))
        return trace
    for node in nodes:
        trace.append(("free_node", PLT_DELETE, NODE_SIZE, node))
    trace.append(("memset", PLT_MEMSET, buf_begin, buf_size))
    trace.append(("zero", "+0xf0"))
    trace.append(("zero", "+0xe8"))
    if buf_begin != (inline_base + 0x108) & MASK64:
        trace.append(("free_buffer", PLT_DELETE, buf_begin,
                      buf_size))
    for field, member in (("+0xd0", member_d0),
                          ("+0xc0", member_c0),
                          ("+0xb0", member_b0)):
        if not _is_null_qword(member):
            trace.append(("release", HELPER_RELEASE, field))
    trace.append(("call", SUB_CLEAR, "+0x58"))
    if sub_buf_begin != (inline_base + 0x88) & MASK64:
        trace.append(("free_buffer_tail", PLT_DELETE,
                      sub_buf_begin, (sub_count * 8) & MASK64))
    return trace
