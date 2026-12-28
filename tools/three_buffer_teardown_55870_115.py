"""Python model of node #115 routine 0x5d55870: three-buffer teardown.

The routine takes one object pointer, returns nothing, and frees four
fields in a fixed order. It writes nothing back to the object. The
model records the observable frees in order; it does not model the
contents of the buffers or the internals of the release helper
0x5d350c0 (pinned by call shape only; its contract is established
in the RE-001 derived-destructor packet for the same address).

Buffer rule (all three buffers): a null begin pointer skips that
buffer only; otherwise the sized delete is (begin, end - begin),
including size 0 for an empty but non-null buffer.
"""

MASK64 = (1 << 64) - 1


def _pointer(name, value):
    """Read a pointer field at native qword width: exact integers
    only (bool refused), masked to 64 bits, so wide/negative inputs
    wrap as the register does. An int subclass can override __and__
    to mask a null pointer to a live address (or invent the
    sized-delete length); a qword pointer field holds an exact
    integer, as the buffer-inner sibling model (0x5d58ed0) reads it.
    """
    if type(value) is not int:
        raise ValueError("%s must be a qword pointer" % name)
    return value & MASK64


def teardown(buf_a, buf_b, buf_c, ref48):
    """Return the ordered list of observable frees.

    Each buf is (begin, end). None and integer zero represent a null
    pointer. A non-null ref48 identifies the refcounted field.
    A free is ("sized_delete", buffer_name, begin, size) or
    ("release", ref48).
    """
    # Each live pair gets the routine's unchecked qword
    # subtraction; a begin that reads as null skips its end load.
    buffers = []
    for name, buf in (("A", buf_a), ("B", buf_b), ("C", buf_c)):
        # Each buffer is the documented (begin, end) pair: a list,
        # dict, string or bytes pair unpacks into begin/end
        # spellings that are not the pair, a tuple subclass spells
        # its slots, and a non-pair crashes raw on the unpack.
        if type(buf) is not tuple or len(buf) != 2:
            raise ValueError(
                "buffer %s must be an exact (begin, end) pair" % name)
        begin, end = buf
        if begin is None:
            continue
        begin = _pointer("buffer %s begin" % name, begin)
        if begin == 0:
            continue
        end = _pointer("buffer %s end" % name, end)
        buffers.append((name, begin, end))
    if ref48 is not None:
        ref48 = _pointer("ref48", ref48)
    # The three buffers and the refcounted field are distinct
    # live allocations: the routine sized-deletes each buffer
    # and then releases ref48, so one allocation spelled in
    # two fields was freed twice (same begin in two buffers,
    # overlapping ranges, an empty begin inside another
    # buffer's range, or ref48 at/inside a buffer that is
    # freed before the release). Refuse the alias before any
    # free is reported; adjacent ranges and a ref48 at a
    # buffer end stay legitimate. A wrapped end<begin range
    # keeps its unchecked qword subtraction and is only
    # checked for an exact begin alias.
    for index, (name, begin, end) in enumerate(buffers):
        for other, obegin, oend in buffers[index + 1:]:
            if begin == obegin or (
                    end >= begin and oend >= obegin
                    and begin < oend and obegin < end):
                raise ValueError(
                    "buffers %s and %s alias one allocation"
                    % (name, other))
        if ref48 and (ref48 == begin
                      or (end >= begin and begin < ref48 < end)):
            raise ValueError(
                "ref48 aliases buffer %s" % name)
    frees = [("sized_delete", name, begin, (end - begin) & MASK64)
             for name, begin, end in buffers]
    if ref48:

        frees.append(("release", ref48))
    return frees
