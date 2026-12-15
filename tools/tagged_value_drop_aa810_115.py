"""Model of the node #115 tagged-value destructor 0x57aa810 (RE-001).

The routine is the drop glue for the 32-byte tagged value whose
widening conversion is pinned by the sibling packet at 0x57ae540:
callers build or widen a value and eventually hand it here. Its own
FDE is 0x57aa810..0x57aa9cd (445 bytes); it is reached by direct
calls only (see the packet census).

Pinned layout (see research/work-items/
RE-001-tagged-value-drop-aa810-115/): the value is 32 bytes.

- +0x00: tag byte. Tags 0..0x14 select through the 21-entry jump
  table at 0x9317a4; any tag byte >= 0x15 takes the table's default
  arm. The routine reads no other byte of the value for the
  no-payload tags.
- +0x08: word A. Meaning by arm: the capacity (in elements) of a
  buffer triple, or the child pointer of the two box arms.
- +0x10: word B. The buffer pointer of a buffer triple.
- +0x18: word C. The length (in elements) of a buffer triple.

Pinned behaviour, reproduced exactly (the model returns the ordered
list of effects; addresses are the integers stored in the fields):

- No-payload arms (tags 0..11, 13, 15, 16, 18): no effect at all.
  The routine returns without reading +0x08/+0x10/+0x18 and without
  any call.
- Byte-buffer arms (tags 12, 14): if A == 0, no effect. Otherwise
  one sized deallocation, dealloc(B, A): the size is A unshifted,
  so A is a capacity in 1-byte elements and C is never read.
- Box arms (tags 17, 19): a recursive drop of the child at A (the
  same routine, same rules), then dealloc(A, 0x20) unconditionally.
  The two tags have identical bodies (tag 17's body jumps to the
  shared tail of tag 19's).
- Value-vector arm (tag 20): drop each of the C elements at
  B + 0x20*i, in increasing address order, with the *twin*
  destructor 0x5b20680 (a second, self-recursive instantiation of
  this same 21-tag decision table); then, if A != 0,
  dealloc(B, A << 5). The elements are not dropped by this routine
  itself: the recursion asymmetry is in the bytes.
- Pair-vector arm (every tag >= 0x15, the jump table's default):
  for each of the C pairs at B + 0x40*i, in increasing address
  order, drop the pair's first half (B + 0x40*i) and then its
  second half (B + 0x40*i + 0x20), both with the twin destructor;
  then, if A != 0, dealloc(B, A << 6).

Every deallocation goes through GOT slot 0x64df4a0, an
R_X86_64_RELATIVE relocation with addend 0x635de30 (the binary's
sized-deallocation entry), always with the third argument 0. The
routine writes nothing: no store in its body touches the value,
the buffers, or any other memory.

Unwind behaviour is pinned structurally in the packet (LSDA): a
raise out of an element or pair drop continues the same arm's
cleanup over the not-yet-dropped remainder, deallocates the
buffer through the same slot as a call, and resumes unwinding
with _Unwind_Resume; a raise out of a box arm's recursion frees
the 32-byte box first. A raise inside such a cleanup call itself
routes to the panic-in-a-destructor shim (slot 0x64df4c0, addend
0x1680cab, message "panic in a destructor during cleanup"). The
model runs that cleanup: the optional ``emit`` callback receives
each effect as it occurs and may raise to stand in for a raising
twin, pair or recursive drop, and a raise out of a cleanup effect
raises CleanupPanic instead of resuming the original unwind.

The twin destructor's body, the pair glue 0x5b0ad70 (which drops a
pair by two twin calls), the deallocation entry's body and the
widening conversion's body are cited, not modelled here.
"""

VALUE_SIZE = 0x20
ELEMENT_SIZE = 0x20
PAIR_SIZE = 0x40
MASK64 = (1 << 64) - 1


def _tag(value):
    """Read the +0x00 tag byte: an exact integer, low byte only."""
    if type(value) is not int:
        raise ValueError("tag must be an exact integer")
    return value & 0xFF


def _qword(name, value):
    """Read a +0x08/+0x10/+0x18 word at native qword width."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


NO_PAYLOAD_TAGS = frozenset(
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 16, 18))
BYTE_BUFFER_TAGS = frozenset((12, 14))
BOX_TAGS = frozenset((17, 19))
VECTOR_TAG = 20
FIRST_PAIR_TAG = 0x15


class Value:
    """A 32-byte tagged value, as the four words the drop reads."""

    __slots__ = ("tag", "a", "b", "c")

    def __init__(self, tag, a=0, b=0, c=0):
        # The tag byte is read by every arm; A/B/C are stored
        # verbatim and read exactly by the arm that touches them,
        # so a no-payload value never has its words read at all.
        self.tag = _tag(tag)
        self.a = a
        self.b = b
        self.c = c

    def __repr__(self):
        return (f"Value(tag={self.tag}, a={self.a:#x}, "
                f"b={self.b:#x}, c={self.c:#x})")


PANIC_SHIM_SLOT = 0x64DF4C0
PANIC_SHIM = 0x1680CAB
PANIC_MESSAGE = "panic in a destructor during cleanup"


class CleanupPanic(Exception):
    """A raise inside a landing-pad cleanup call reaches the
    panic-in-a-destructor shim at 0x1680cab through slot
    0x64df4c0 instead of resuming the original unwind."""


def drop(value, heap, emit=None):
    """Return the ordered effects of dropping ``value``.

    ``heap`` resolves a pointer to the Value stored there; it is
    consulted only by the box arms, for the child at field A.
    Effects are ("twin", address) for an element drop by the twin
    destructor 0x5b20680, ("self", address) for a recursive entry
    into this routine, and ("dealloc", pointer, size) for a sized
    deallocation through slot 0x64df4a0 with third argument 0.

    ``emit``, when given, receives each effect as it occurs; a
    raise out of it stands in for that drop call raising, and the
    landing-pad cleanup for the arm then runs over the remainder
    before the exception propagates.
    """
    if type(value) is not Value:
        raise ValueError("value must be an exact Value")
    if emit is not None and not callable(emit):
        raise ValueError("emit must be callable")
    # Snapshot the tag once: a callback mutating the value mid-drop
    # cannot switch arms, and each arm below snapshots the words it
    # reads before the first effect it emits.
    tag = _tag(value.tag)
    effects = []

    def record(effect):
        effects.append(effect)
        if emit is not None:
            emit(effect)

    def cleanup(effect):
        try:
            record(effect)
        except Exception as second:
            raise CleanupPanic(PANIC_MESSAGE) from second

    if tag >= FIRST_PAIR_TAG:
        a = _qword("word A", value.a)
        c = _qword("word C", value.c)
        # B is read for the pair addresses and the buffer dealloc;
        # with no pairs and no capacity it stays unread.
        base = _qword("word B", value.b) if c or a else 0
        size = (a << 6) & MASK64
        for i in range(c):
            pair = (base + PAIR_SIZE * i) & MASK64
            try:
                record(("twin", pair))
            except Exception:
                cleanup(("twin", (pair + ELEMENT_SIZE) & MASK64))
                for j in range(i + 1, c):
                    rest = (base + PAIR_SIZE * j) & MASK64
                    cleanup(("twin", rest))
                    cleanup(("twin", (rest + ELEMENT_SIZE) & MASK64))
                if a != 0:
                    cleanup(("dealloc", base, size))
                raise
            try:
                record(("twin", (pair + ELEMENT_SIZE) & MASK64))
            except Exception:
                for j in range(i + 1, c):
                    rest = (base + PAIR_SIZE * j) & MASK64
                    cleanup(("twin", rest))
                    cleanup(("twin", (rest + ELEMENT_SIZE) & MASK64))
                if a != 0:
                    cleanup(("dealloc", base, size))
                raise
        if a != 0:
            record(("dealloc", base, size))
    elif tag in NO_PAYLOAD_TAGS:
        pass
    elif tag in BYTE_BUFFER_TAGS:
        a = _qword("word A", value.a)
        if a != 0:
            # B is the dealloc pointer, read only on this arm;
            # C is never read by the byte-buffer arms.
            record(("dealloc", _qword("word B", value.b), a))
    elif tag in BOX_TAGS:
        a = _qword("word A", value.a)
        if not callable(heap):
            raise ValueError("heap must be callable")
        child = heap(a)
        record(("self", a))
        try:
            effects.extend(drop(child, heap, emit))
        except CleanupPanic:
            raise
        except Exception:
            cleanup(("dealloc", a, VALUE_SIZE))
            raise
        record(("dealloc", a, VALUE_SIZE))
    elif tag == VECTOR_TAG:
        a = _qword("word A", value.a)
        c = _qword("word C", value.c)
        base = _qword("word B", value.b) if c or a else 0
        size = (a << 5) & MASK64
        for i in range(c):
            try:
                record(("twin", (base + ELEMENT_SIZE * i) & MASK64))
            except Exception:
                for j in range(i + 1, c):
                    cleanup(("twin",
                             (base + ELEMENT_SIZE * j) & MASK64))
                if a != 0:
                    cleanup(("dealloc", base, size))
                raise
        if a != 0:
            record(("dealloc", base, size))
    return effects
