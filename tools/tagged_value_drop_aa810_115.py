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


def _getattr_strict(value, name, *args):
    """getattr(value, name[, default]) refusing an empty computed name.

    A computed attribute name that silently collapsed to "" never
    identifies a real attribute: getattr(obj, "", default) returns
    the default, indistinguishable from a legitimately missing
    attribute, so a stripped field name or empty marker is masked
    as "absent" and surfaces far downstream. Reject an empty str
    name; every other call delegates unchanged, including the
    optional default.
    """
    if isinstance(name, str) and not name:
        raise ValueError("getattr name is empty; refusing silent default on %r" % (value,))
    return getattr(value, name, *args)


VALUE_SIZE = 0x20
ELEMENT_SIZE = 0x20
PAIR_SIZE = 0x40
MASK64 = (1 << 64) - 1

NO_PAYLOAD_TAGS = frozenset(
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 16, 18))
BYTE_BUFFER_TAGS = frozenset((12, 14))
BOX_TAGS = frozenset((17, 19))
VECTOR_TAG = 20
FIRST_PAIR_TAG = 0x15


def _field(obj, name):
    # A deleted modelled field crashed raw with AttributeError
    # instead of refusing like every other malformed spelling.
    try:
        return _getattr_strict(obj, name)
    except AttributeError:
        raise ValueError("%s is missing field %r"
                         % (type(obj).__name__, name)) from None


class Value:
    """A 32-byte tagged value, as the four words the drop reads."""

    __slots__ = ("tag", "a", "b", "c")

    def __init__(self, tag, a=0, b=0, c=0):
        # The four words are native fields: tag is the +0x00 byte,
        # a/b/c are the +0x08/+0x10/+0x18 qwords. Exact integers
        # only, read at native width -- a bool tag aliased tag 1,
        # an int subclass invented its word through __and__, a
        # float/str field crashed mid-drop after earlier effects,
        # and a negative length read as an empty vector instead
        # of the huge qword the binary would walk.
        for name, value in (("tag", tag), ("a", a), ("b", b),
                            ("c", c)):
            if type(value) is not int:
                raise ValueError(
                    "Value.%s must be an exact integer" % name)
        self.tag = tag & 0xFF
        self.a = a & MASK64
        self.b = b & MASK64
        self.c = c & MASK64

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


def _words(value):
    tag = _field(value, "tag")
    a = _field(value, "a")
    b = _field(value, "b")
    c = _field(value, "c")
    for name, word in (("tag", tag), ("a", a), ("b", b), ("c", c)):
        if type(word) is not int:
            raise ValueError(
                "Value.%s must be an exact integer" % name)
    return tag & 0xFF, a & MASK64, b & MASK64, c & MASK64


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
    # The dropped value is the exact 32-byte record: a subclass
    # property (or any other shape) could feed the arm dispatch
    # fields that were never stored. The callees are checked
    # before any effect, so a non-callable emit is refused here
    # instead of being mistaken for a raising drop inside the
    # landing-pad cleanup.
    if type(value) is not Value:
        raise ValueError("value must be the exact Value record")
    if emit is not None and not callable(emit):
        raise ValueError("emit must be callable or None")
    # Snapshot the four words at entry: an emit callback that
    # mutates the record mid-drop must not rewrite the arm, the
    # element count, or the deallocation the binary already read.
    tag, a, b, c = _words(value)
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
        # Element addresses are qword pointer arithmetic: a
        # buffer near the top of the address space wraps
        # modulo 2**64, it does not yield a wider address.
        base = b
        for i in range(c):
            try:
                record(("twin", (base + PAIR_SIZE * i) & MASK64))
            except Exception:
                cleanup(("twin", (base + PAIR_SIZE * i
                         + ELEMENT_SIZE) & MASK64))
                for j in range(i + 1, c):
                    cleanup(("twin", (base + PAIR_SIZE * j) & MASK64))
                    cleanup(("twin", (base + PAIR_SIZE * j
                             + ELEMENT_SIZE) & MASK64))
                if a != 0:
                    cleanup(("dealloc", b, (a << 6) & MASK64))
                raise
            try:
                record(("twin", (base + PAIR_SIZE * i
                        + ELEMENT_SIZE) & MASK64))
            except Exception:
                for j in range(i + 1, c):
                    cleanup(("twin", (base + PAIR_SIZE * j) & MASK64))
                    cleanup(("twin", (base + PAIR_SIZE * j
                             + ELEMENT_SIZE) & MASK64))
                if a != 0:
                    cleanup(("dealloc", b, (a << 6) & MASK64))
                raise
        if a != 0:
            record(("dealloc", b, (a << 6) & MASK64))
    elif tag in NO_PAYLOAD_TAGS:
        pass
    elif tag in BYTE_BUFFER_TAGS:
        if a != 0:
            record(("dealloc", b, a))
    elif tag in BOX_TAGS:
        if not callable(heap):
            raise ValueError("heap must be callable")
        child = heap(a)
        if type(child) is not Value:
            raise ValueError("heap must resolve to the exact Value")
        try:
            record(("self", a))
        except CleanupPanic:
            raise
        except Exception:
            # The ("self", a) effect is the recursive drop call
            # itself: a raise out of it is the box arm's recursion
            # raising, so the landing pad frees the 32-byte box
            # before the unwind resumes, exactly as for a raise
            # out of the child's own effects below. Recording it
            # outside the cleanup left the box allocated.
            cleanup(("dealloc", a, VALUE_SIZE))
            raise
        # A malformed child record refuses here, before the
        # recursive drop: it is not a raising drop, so the
        # landing-pad cleanup deallocation does not run.
        _words(child)
        try:
            effects.extend(drop(child, heap, emit))
        except CleanupPanic:
            raise
        except Exception:
            cleanup(("dealloc", a, VALUE_SIZE))
            raise
        record(("dealloc", a, VALUE_SIZE))
    elif tag == VECTOR_TAG:
        base = b
        for i in range(c):
            try:
                record(("twin", (base + ELEMENT_SIZE * i) & MASK64))
            except Exception:
                for j in range(i + 1, c):
                    cleanup(("twin", (base + ELEMENT_SIZE * j) & MASK64))
                if a != 0:
                    cleanup(("dealloc", b, (a << 5) & MASK64))
                raise
        if a != 0:
            record(("dealloc", b, (a << 5) & MASK64))
    return effects
