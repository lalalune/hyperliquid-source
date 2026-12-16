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
    """Read a pointer field at native qword width."""
    # Exact int only: an int subclass overriding __and__ could
    # make the qword mask below read a different pointer.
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
        # A buffer is an ordered (begin, end) pair: a str/bytes/
        # dict/set spelling would unpack characters/keys/members
        # as the two pointers, which no buffer pair does.
        if type(buf) in (str, bytes, bytearray, dict, set, frozenset):
            raise ValueError("buffer %s must be a (begin, end) pair" % name)
        begin, end = buf
        if begin is None:
            continue
        begin = _pointer("buffer %s begin" % name, begin)
        if begin == 0:
            continue
        end = _pointer("buffer %s end" % name, end)
        buffers.append((name, begin, end))
    frees = [("sized_delete", name, begin, (end - begin) & MASK64)
             for name, begin, end in buffers]
    if ref48 is not None:
        ref48 = _pointer("ref48", ref48)
    if ref48:

        frees.append(("release", ref48))
    return frees
