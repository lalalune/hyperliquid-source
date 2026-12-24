"""Model of node #115 routine 0x5d51d10: drain until quiet.

The routine takes one argument: an object pointer in rdi. It
keeps calling the worker at 0x606ccb0 with the object's field at
+0xa10 (the address of that field, via lea) until the object is
quiet, where quiet means BOTH pending indicators are zero:

  * the qword at object +0x1430, and
  * the dword at object +0x143c.

The check order, read from the whole-function excerpt in the
packet, matters for what is observed per iteration: each
iteration reads the +0x1430 qword first; only when it is zero
does the iteration read the +0x143c dword. A non-zero qword
calls the worker immediately without reading the dword, and a
zero qword with a non-zero dword calls the worker as well. The
routine returns (in rax, the original object pointer) only after
an iteration that reads a zero qword and then a zero dword.

The routine writes nothing itself and makes exactly one kind of
call: the worker at 0x606ccb0, always with the same argument
(object +0xa10). It has no tail jump out and no landing-pad
block inside its FDE range; the bytes after the range
(0x5d51d53..0x5d51d80) are int3 padding followed by a separate
routine's landing-pad block, not part of this routine.

NOT claimed: what the worker does, what the two pending fields
denote, or what the +0xa10 field denotes. The model therefore
takes the worker as a caller-supplied callable and the pending
fields as plain integers, and pins only the loop contract: the
call argument, the termination condition, the check order, and
the read counts per iteration.
"""

ROUTINE_ADDRESS = 0x5D51D10
ROUTINE_FDE = "0x5d51d10..0x5d51d53"
ROUTINE_SIZE_BYTES = 67
WORKER_ADDRESS = 0x606CCB0
CALLEE_ARG_OFFSET = 0xA10
PENDING_QWORD_OFFSET = 0x1430
PENDING_DWORD_OFFSET = 0x143C

UINT64_MAX = 2 ** 64 - 1
UINT32_MAX = 2 ** 32 - 1


def _pending(value, limit, label):
    # The pending fields are a qword (+0x1430) and a dword (+0x143c):
    # read at native width, so 2**64 is qword 0 and -1 is all-ones.
    if type(value) is not int:
        raise ValueError("%s must be an integer" % label)
    return value & limit


class DrainObject:
    """The object as the routine sees it.

    ``pending_qword`` is the qword at +0x1430 and
    ``pending_dword`` is the dword at +0x143c. A worker mutates
    these fields (in the model, by holding a reference to this
    object); the routine itself only reads them.
    """

    def __init__(self, pending_qword=0, pending_dword=0):
        self.pending_qword = _pending(pending_qword, UINT64_MAX,
                                      "pending_qword")
        self.pending_dword = _pending(pending_dword, UINT32_MAX,
                                      "pending_dword")


class DrainTrace:
    """What one drain run observed: call count and read counts."""

    def __init__(self, calls, qword_reads, dword_reads):
        # Trace counts are plain non-negative tallies: a bool or
        # float count aliases 1 / spells a fractional read count
        # no drain run can observe.
        for name, value in (("calls", calls),
                            ("qword_reads", qword_reads),
                            ("dword_reads", dword_reads)):
            if type(value) is not int or value < 0:
                raise ValueError("%s must be an exact count" % name)
        self.calls = calls
        self.qword_reads = qword_reads
        self.dword_reads = dword_reads


def _pinned(name, expected):
    # ROUTINE_ADDRESS/ROUTINE_FDE/ROUTINE_SIZE_BYTES and WORKER_ADDRESS
    # record the routine 0x5d51d10 and worker 0x606ccb0 this model
    # implements, CALLEE_ARG_OFFSET is the +0xa10 field address handed
    # to the worker, PENDING_QWORD_OFFSET/PENDING_DWORD_OFFSET the
    # +0x1430/+0x143c pending fields, and UINT64_MAX/UINT32_MAX the
    # qword/dword widths they are read at: rebound or deleted, the
    # worker was called with another field address or pending bits above
    # the rebound width read as quiet.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('ROUTINE_ADDRESS', 0x5d51d10)
    _pinned('ROUTINE_FDE', '0x5d51d10..0x5d51d53')
    _pinned('ROUTINE_SIZE_BYTES', 0x43)
    _pinned('WORKER_ADDRESS', 0x606ccb0)
    _pinned('CALLEE_ARG_OFFSET', 0xa10)
    _pinned('PENDING_QWORD_OFFSET', 0x1430)
    _pinned('PENDING_DWORD_OFFSET', 0x143c)
    _pinned('UINT64_MAX', 0xffffffffffffffff)
    _pinned('UINT32_MAX', 0xffffffff)

def drain_until_quiet(obj, worker):
    """Run the routine's loop over ``obj`` with ``worker``.

    ``worker`` is called with the single argument
    ``CALLEE_ARG_OFFSET`` (the object field at +0xa10, passed by
    address in the binary) once per loop iteration that finds a
    pending indicator non-zero. Returns a DrainTrace. The loop
    has no bound in the binary: a worker that never clears both
    pending fields never returns, so callers must use a worker
    that clears them (the tests do).
    """
    # Exact DrainObject only: a subclass can spell both pending
    # fields through properties, so the loop would read quiet
    # (or pending) values the object never held and return
    # while work is still pending at +0x1430/+0x143c.
    _pinned_constants()
    if type(obj) is not DrainObject:
        raise TypeError("obj must be a DrainObject")
    if not callable(worker):
        raise TypeError("worker must be callable")
    calls = 0
    qword_reads = 0
    dword_reads = 0
    while True:
        qword_reads += 1
        # Re-read at native width each iteration: a worker that
        # mutates a pending field to a bool/float refuses
        # instead of aliasing 1; the dword stays unread while
        # the qword is non-zero.
        missing = object()
        pending_qword = getattr(obj, "pending_qword", missing)
        if pending_qword is missing:
            raise ValueError("pending_qword field must be stored")
        if _pending(pending_qword, UINT64_MAX,
                    "pending_qword") != 0:
            worker(CALLEE_ARG_OFFSET)
            calls += 1
            continue
        dword_reads += 1
        pending_dword = getattr(obj, "pending_dword", missing)
        if pending_dword is missing:
            raise ValueError("pending_dword field must be stored")
        if _pending(pending_dword, UINT32_MAX,
                    "pending_dword") != 0:
            worker(CALLEE_ARG_OFFSET)
            calls += 1
            continue
        return DrainTrace(calls, qword_reads, dword_reads)
