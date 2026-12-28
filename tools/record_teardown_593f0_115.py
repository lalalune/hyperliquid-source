#!/usr/bin/env python3
"""Model of node #115 routine 0x5d593f0 (FDE 0x5d593f0..0x5d594dd).

Record teardown: for each 0x130-byte record in the holder range
[holder+0x00, holder+0x08), dispose four pointer/capacity fields in
order (+0x100, +0xe0, +0x50, +0x30) with the short-form rule, then
free the holder buffer (begin, [holder+0x10] - begin) via a tail
jump to the sized-delete PLT, or return plainly when the buffer
is null.

Each field is a pointer at +0x00 and a capacity at +0x10 relative
to the field base (so the short-form address is field base + 0x10):
a pointer equal to that address frees nothing, otherwise the sized
delete frees (pointer, capacity + 1). The routine writes nothing to
the holder or the records: no field is reset, the +0x08 end is not
reset, and the holder itself is never freed. It performs no canary
check and makes no call other than the sized-delete PLT.

Preconditions (matching the binary's assumptions): the record range
is valid, or the buffer is null with an empty range. A null buffer
with a non-empty range is not modelled (the binary would dereference
the null begin).
"""

FIELD_OFFSETS = (0x100, 0xE0, 0x50, 0x30)
STRIDE = 0x130
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def dispose_field(field):
    """field is ("short",) or ("heap", capacity). Returns the op."""
    if type(field) is not tuple or not field or type(field[0]) is not str:
        raise ValueError("field is not a (kind, ...) tuple")
    if field[0] == "short":
        if len(field) != 1:
            raise ValueError("short field carries no capacity")
        return "skip_short_field"
    if field[0] != "heap":
        raise ValueError("unknown field kind")
    if len(field) != 2:
        raise ValueError("heap field is a (kind, capacity) pair")
    capacity = _qword("capacity", field[1])
    return ("free_field", (capacity + 1) & MASK64)


def record_teardown(holder):
    """holder: {"elements": [[field x 4] per record],
    "buffer": None|size}.
    Returns the ordered op list."""
    # The holder is the documented plain dict: a dict subclass
    # spells elements/buffer through __getitem__ (answering a
    # different buffer on the post-traversal reload), and a
    # list/string/bool holder or a missing field crashed raw
    # instead of refusing. Both fields are read on every arm.
    if type(holder) is not dict or not all(
            any(type(key) is str and key == field for key in holder)
            for field in ("elements", "buffer")):
        raise ValueError(
            "holder must be an exact dict with elements/buffer")
    elements = holder["elements"]
    buffer = holder["buffer"]
    if type(elements) is not list:
        raise ValueError("elements is not a list")
    if buffer is None:
        if elements:
            raise ValueError("null buffer with a non-empty range")
        return ["return_null_buffer"]
    # Records occupy distinct slots in the contiguous range:
    # the same element list object appearing twice aliases one
    # record into two slots and would emit its field frees
    # twice. Refuse the alias before emitting any op. Distinct
    # records with equal field values remain fine.
    seen_ids = set()
    for element in elements:
        if id(element) in seen_ids:
            raise ValueError("record element is aliased into two slots")
        seen_ids.add(id(element))
    ops = []
    for index, element in enumerate(elements):
        if type(element) is not list:
            raise ValueError("record is not a list")
        if len(element) != 4:
            raise ValueError("each record holds exactly four fields")
        for field_index, field in enumerate(element):
            op = dispose_field(field)
            if isinstance(op, tuple):
                ops.append((index, field_index, op[0], op[1]))
            else:
                ops.append((index, field_index, op))
    # The empty range branches past 0x5d5949a. Both nonempty exits
    # reload begin before testing it and reading the final span.
    if elements:
        buffer = holder["buffer"]
    if buffer is None:
        ops.append("return_null_buffer")
    else:
        ops.append(("free_buffer", _qword("buffer", buffer)))
    return ops
