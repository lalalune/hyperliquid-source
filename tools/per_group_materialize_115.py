"""Node #115 per-group materialize step (0x5f6a630) with its factory leaf.

RE-001 work item. This is a complete behavior, not a lone-window
fragment: the step takes one group entry (a byte range of 8-byte
element pointers) plus an allocator owner, allocates one 80-byte
output record per element, initializes every record with a fixed
pattern, and then fills each record end to end from its source
element: the element's first five qwords, the element pointer, a
freshly concatenated copy of the element's two byte segments, and
the segment lengths and pointers. The pipeline group pass
(0x5f801f0, pinned by the earlier RE-001 pipeline item and
referenced here, not re-claimed) calls this step once per group;
its other known call site is 0x5da98b8, recorded site-only.

Native layout (all offsets from the disassembly of work/hl-node-115.bin,
bound to provenance/artifacts.json digest a6e2897c...5301):

  materialize(out, group, owner, allocator):
    span = group.end - group.begin       (64-bit wrapping difference)
    count = span >> 3                    (arithmetic shift of the
                                          signed difference)
    out.count = count
    buffer = allocator(owner, count * 80 mod 2**64, 0, 0)
    if span (unsigned) > 0xcccccccccccccc8:
        throw bad_array_new_length       (after the allocator call)
    out.buffer = buffer
    for i in 0..count-1:                 (skipped when count == 0)
        slot = buffer + 80 * i
        slot = init_pattern()            (see below; one factory
                                          call per slot, see
                                          factory_value)
    if span == 0: return
    i = 0
    loop:                                (do-while: runs at least
                                          once when span != 0, so a
                                          1..7-byte span still
                                          materializes exactly one
                                          element)
        elt = group.elements[i]
        seg1 = elt.seg1; seg2 = elt.seg2
        concat = allocator(owner, len(seg1) + len(seg2) mod 2**64,
                           0, 0)
        concat[0:len(seg1)] = seg1       (memcpy)
        concat[len(seg1):] = seg2        (memcpy)
        slot = buffer + 80 * i
        slot.f00 = elt.f00; slot.f08 = elt.f08; slot.f10 = elt.f10
        slot.f18 = elt.f18; slot.f20 = elt.f20
        slot.f28 = elt pointer; slot.f30 = concat pointer
        slot.f38 = len(seg1)
        slot.f40 = concat pointer + len(seg1)
        slot.f48 = len(seg2)
        i += 1
    while i < count                      (unsigned compare)

  init_pattern() per slot (80 bytes, ten qwords):
    +0x00 = 0
    +0x08 = factory_value(0, 0) = 0      (see factory_value)
    +0x10 = 0
    +0x18 = 0x00FFFFFFFFFFFFFF
    +0x20 = 0
    +0x28 = 0
    +0x30 = 0x4376FD                     (literal constant; what it
                                          points to is not claimed)
    +0x38 = 0
    +0x40 = 0x4376FD
    +0x48 = 0
  Every init field is overwritten by the fill phase when count > 0,
  so the init pattern is observable only in the call log (one
  factory call per slot), never in a finished slot.

  factory_value(a, b):                   (the 15-byte leaf 0x5f54680)
    return (a | (b << 62)) mod 2**64
  Called here with (0, 0) only, so the stored value is always 0;
  the leaf's general form is recorded because it is the whole
  function, not because this call site varies it.

The allocator is a virtual method (offset 0x18 of the owner's table)
and stays an oracle: the model passes it (size, rdx, rcx) exactly as
the native code does -- rdx is 0 on the first call of each phase
rdx is 0 and rcx is 0 on every allocator call -- the bulk call
clears them at 0x5f6a659 (xor %edx) and 0x5f6a636 (xor %ecx), and
the fill call clears them inside each loop iteration at 0x5f6a734
(xor %edx) and 0x5f6a756 (xor %ecx) --
and takes the returned opaque buffer token. Whether the allocator
reads the trailing arguments is its own business and is not pinned.
memcpy is the libc routine; the model copies the segment bytes.

Assumptions recorded explicitly:
  * The caller supplies at least as many elements as the fill phase
    reads; a shorter list would read out of bounds natively and is
    rejected by the model.
  * Segment byte strings are the bytes the native code would copy;
    a segment pointer that is null with a nonzero length would
    fault natively and is rejected by the model.
  * The group entry's third qword (+0x10) is never read by this
    function and is not an input of the model.
  * The output record's fields past +0x08 are not written by this
    function and are not part of the model.
  * No return value is claimed: the known callers continue without
    reading rax after the call.
  * A negative byte span always trips the span limit (its unsigned
    value is at least 2**63, above the limit), so the length throw
    fires before any loop and a negative count never reaches the
    init loop.
"""

import inspect

MASK64 = (1 << 64) - 1

# Native bad_array_new_length trip point for the element byte span.
SPAN_LIMIT = 0xcccccccccccccc8

# Literal constants stored by the per-slot initialization.
INIT_TAG = 0x4376FD
INIT_MASK56 = 0x00FFFFFFFFFFFFFF


class BadArrayNewLength(Exception):
    """Native __cxa_throw_bad_array_new_length for an overlong span."""



def _exact(value, bits, name):
    """Read a native field at exact width: bool/float spellings refuse,
    wide values wrap to the field width."""
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact {bits}-bit integer")
    return value & ((1 << bits) - 1)


def _signed64(value, name):
    value = _exact(value, 64, name)
    return value - (1 << 64) if value >= (1 << 63) else value


def _bytes_like(value, name):
    # A segment is the raw byte buffer memcpy copies, measured
    # in underlying bytes (a wide-element memoryview reads as
    # its storage). Exact types only, as for the qword, dict
    # and element-range gates in this module: the buffer
    # protocol does not read a subclass's storage either,
    # because a bytes/bytearray subclass can define __buffer__
    # and spell a segment it never held (bytes(b"AB") through
    # __buffer__ returning b"EVIL!" concatenates b"EVIL!"),
    # and a __buffer__ returning a strided view is compacted
    # by tobytes() past the contiguity gate below.
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError(f"{name} must be a byte buffer")
    if type(value) is memoryview and (value.ndim != 1
                                      or not value.c_contiguous):
        # tobytes() compacts a strided view (every other byte)
        # and flattens a multi-dimensional one, so the
        # concatenation would copy bytes at offsets memcpy
        # never reads; only a contiguous 1-D view spells the
        # segment.
        raise ValueError(f"{name} must be a byte buffer")
    return memoryview(value).tobytes()


def _exact_dict(value, name):
    # out, the group entry and each element are plain dicts: a
    # dict subclass can spell the fields it never held through
    # __getitem__ and swallow the out stores through
    # __setitem__, and a non-mapping faults raw.
    if type(value) is not dict:
        raise ValueError(f"{name} must be an exact dict")
    return value


def _field(record, name, owner):
    # Field names are exact str keys: a str-subclass key
    # hash-equals the field name without being it, so a plain
    # lookup spelled the documented group/element record
    # through a key nobody stored under that name. Anything
    # else is the missing field the plain lookup refused.
    for key in record:
        if type(key) is str and key == name:
            return record[key]
    raise ValueError(f"{owner} is missing field {name!r}")


def _check_store_key(record, name):
    # A pre-existing respelled key would keep the store under that
    # spelling (the exact-key store lands in the same slot),
    # including when the allocator respells it while it runs:
    # out would carry "count"/"buffer" under a str-subclass key
    # nobody stored under that name, as _field already refuses
    # for the group/element input records.
    if any(key == name and type(key) is not str for key in record):
        raise ValueError(f"out key {name!r} is not an exact str")


def u64(value):
    return _exact(value, 64, "value")


def factory_value(a, b):
    """The 0x5f54680 leaf: (a | (b << 62)) mod 2**64."""
    return u64(_exact(a, 64, 'a') | (_exact(b, 64, 'b') << 62))


def init_pattern():
    """One initialized 80-byte slot, as ten qwords by offset."""
    return {
        0x00: 0,
        0x08: factory_value(0, 0),
        0x10: 0,
        0x18: INIT_MASK56,
        0x20: 0,
        0x28: 0,
        0x30: INIT_TAG,
        0x38: 0,
        0x40: INIT_TAG,
        0x48: 0,
    }


def materialize(out, group, allocator):
    """Run the per-group materialize step.

    out: dict receiving "count" and "buffer".
    group: dict with "byte_span" (the signed 64-bit end-begin
        difference) and "elements" (source elements in order).
        Each element is a dict with qwords "f00", "f08", "f10",
        "f18", "f20" and byte strings "seg1", "seg2".
    allocator: callable(size, rdx, rcx) returning an opaque buffer
        token. The model also accepts a size-only callable, which
        is wrapped.

    Returns a dict with the output record, the finished slots, the
    init slots (overwritten by the fill phase when count > 0), the
    concatenation buffers, and the call log.
    """
    if allocator is None or not callable(allocator):
        # A non-callable allocator otherwise faults raw at the
        # bulk call, after out["count"] was already stored.
        raise ValueError("allocator oracle is required")
    _exact_dict(out, "out")
    _exact_dict(group, "group")

    # The documented size-only form is wrapped by arity, decided
    # from the signature up front: probing by calling would either
    # double-call a failing allocator or mask its own TypeError.
    try:
        parameters = list(inspect.signature(allocator).parameters.values())
    except (TypeError, ValueError):
        parameters = []
    positional = [p for p in parameters
                  if p.kind in (inspect.Parameter.POSITIONAL_ONLY,
                                inspect.Parameter.POSITIONAL_OR_KEYWORD)]
    variadic = any(p.kind is inspect.Parameter.VAR_POSITIONAL
                   for p in parameters)
    if len(positional) == 1 and not variadic:
        def alloc(size, rdx, rcx):
            return allocator(size)
    else:
        def alloc(size, rdx, rcx):
            return allocator(size, rdx, rcx)

    byte_span = _signed64(_field(group, "byte_span", "group"),
                          "byte_span")
    elements = _field(group, "elements", "group")
    if type(elements) not in (list, tuple):
        # The element range is an exact list/tuple: a dict range
        # faults raw on the fill slice and a custom sequence can
        # answer differently on each read.
        raise ValueError("elements must be an exact list/tuple")
    span_u = u64(byte_span)
    count = byte_span >> 3  # arithmetic shift of the signed difference
    # Capture the elements the fill phase will read before writing
    # out or calling the allocator, so an allocator that rewrites
    # an element cannot change what the fill copies; elements past
    # the fill count and, on the overlong-span throw arm, every
    # element stay unread.
    snapshot = []
    if span_u != 0 and span_u <= SPAN_LIMIT:
        iterations = max(count, 1)
        if len(elements) < iterations:
            raise ValueError(
                "group supplies %d elements, fill phase reads %d"
                % (len(elements), iterations))
        for elt in elements[:iterations]:
            _exact_dict(elt, "element")
            snapshot.append((
                _exact(_field(elt, "f00", "element"), 64, "f00"),
                _exact(_field(elt, "f08", "element"), 64, "f08"),
                _exact(_field(elt, "f10", "element"), 64, "f10"),
                _exact(_field(elt, "f18", "element"), 64, "f18"),
                _exact(_field(elt, "f20", "element"), 64, "f20"),
                _bytes_like(_field(elt, "seg1", "element"), "seg1"),
                _bytes_like(_field(elt, "seg2", "element"), "seg2"),
            ))
    # Refuse respelled out store keys before any store or
    # allocator call; "buffer" is stored only off the
    # overlong-span throw arm, so it stays unread there.
    _check_store_key(out, "count")
    if span_u <= SPAN_LIMIT:
        _check_store_key(out, "buffer")
    out["count"] = count
    calls = {"allocator": [], "factory": 0, "memcpy": []}

    buffer = alloc(u64(count * 80), 0, 0)
    calls["allocator"].append((u64(count * 80), 0, 0))
    if span_u > SPAN_LIMIT:
        raise BadArrayNewLength(
            "element byte span %#x exceeds %#x" % (span_u, SPAN_LIMIT))
    # The allocator ran after the count store and may have
    # respelled either store key; refuse before the buffer
    # store lands under that spelling.
    _check_store_key(out, "count")
    _check_store_key(out, "buffer")
    out["buffer"] = buffer

    init_slots = []
    for _ in range(count) if count > 0 else []:
        calls["factory"] += 1
        init_slots.append(init_pattern())

    slots = []
    concats = []
    if span_u == 0:
        return {"out": out, "slots": slots, "init_slots": init_slots,
                "concats": concats, "calls": calls}
    iterations = max(count, 1)
    for index in range(iterations):
        f00, f08, f10, f18, f20, seg1, seg2 = snapshot[index]
        size = u64(len(seg1) + len(seg2))
        concat = alloc(size, 0, 0)
        calls["allocator"].append((size, 0, 0))
        calls["memcpy"].append((concat, "seg1", len(seg1)))
        calls["memcpy"].append((concat, "seg2", len(seg2)))
        concats.append(seg1 + seg2)
        slot = {
            0x00: f00,
            0x08: f08,
            0x10: f10,
            0x18: f18,
            0x20: f20,
            0x28: ("element", index),
            0x30: ("buffer", concat),
            0x38: len(seg1),
            0x40: ("buffer_offset", concat, len(seg1)),
            0x48: len(seg2),
        }
        slots.append(slot)
    # The per-element concat allocator calls ran after both
    # stores and may have respelled either key; do not hand
    # back an out record spelled through a subclass key.
    _check_store_key(out, "count")
    _check_store_key(out, "buffer")
    return {"out": out, "slots": slots, "init_slots": init_slots,
            "concats": concats, "calls": calls}
