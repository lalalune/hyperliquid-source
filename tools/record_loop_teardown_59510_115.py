#!/usr/bin/env python3
"""Model of node #115 routine 0x5d59510 (FDE 0x5d59510..0x5d596e5).

Record-loop teardown over a vector of 0x1d8-byte records:

1. The holder at rdi is a vector: begin at +0x00, end at +0x08,
   capacity end at +0x10. The end is loaded once at entry; when
   begin equals end the loop is skipped entirely.
2. Per record, in order, eleven string fields are disposed. Each
   field is a pointer/capacity pair; the short-form rule applies:
   a pointer equal to the record base plus the capacity offset
   frees nothing, otherwise a sized delete frees (pointer,
   capacity + 1) through the _ZdlPvm PLT at 0x63f0d80. The fields,
   as (pointer offset, capacity offset), are:
       0x1b0/0x1c0, 0x190/0x1a0, 0x170/0x180, 0x150/0x160,
       0x130/0x140, 0xd0/0xe0, 0xb0/0xc0, 0x80/0x90,
       0x60/0x70, 0x20/0x30, 0x00/0x10.
   For the last field the cursor is advanced by 0x1d8 before its
   delete call; the free order is unchanged, since the next record
   is only processed after that call.
3. Buffer exit: the begin is reloaded from holder+0x00. A null
   begin returns plainly; otherwise the routine tail-jumps to the
   sized-delete PLT freeing (begin, capacity end - begin), where
   capacity end is the qword at holder+0x10. The end slot (+0x08)
   is not reset, the begin slot is not cleared, the holder itself
   is never freed, and no canary check is performed. No call other
   than the sized-delete PLT occurs.

Preconditions (matching the binary's assumptions): the record
range is well-formed (begin/end delimit whole 0x1d8-byte records),
and the buffer range is valid when the begin is non-null.
"""

RECORD_STRIDE = 0x1D8

# (pointer offset, capacity offset), in the order the routine visits them.
FIELDS = [
    (0x1B0, 0x1C0),
    (0x190, 0x1A0),
    (0x170, 0x180),
    (0x150, 0x160),
    (0x130, 0x140),
    (0x0D0, 0x0E0),
    (0x0B0, 0x0C0),
    (0x080, 0x090),
    (0x060, 0x070),
    (0x020, 0x030),
    (0x000, 0x010),
]


MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _pinned(name, expected):
    # RECORD_STRIDE is the 0x1d8 record size routine 0x5d59510 advances
    # its cursor by, FIELDS the eleven (pointer, capacity) offset pairs
    # it disposes per record in order, and MASK64 the qword width the
    # capacities and buffer size wrap at: rebound or deleted, another
    # field count or width passed as the recorded teardown.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('RECORD_STRIDE', 0x1d8)
    _pinned('FIELDS', [(432, 448),
         (400, 416),
         (368, 384),
         (336, 352),
         (304, 320),
         (208, 224),
         (176, 192),
         (128, 144),
         (96, 112),
         (32, 48),
         (0, 16)])
    _pinned('MASK64', 0xffffffffffffffff)

def dispose_string(field):
    """field is ("short",) or ("heap", capacity). Returns the op."""
    _pinned_constants()
    if type(field) is not tuple or not field or type(field[0]) is not str:
        raise ValueError("field is not a (kind, ...) tuple: %r" % (field,))
    if field[0] == "short":
        if len(field) != 1:
            raise ValueError("short field carries no capacity: %r" % (field,))
        return "skip_string"
    if field[0] != "heap":
        raise ValueError("unknown field kind %r" % (field[0],))
    if len(field) != 2:
        raise ValueError("heap field is a (kind, capacity) pair: %r" % (field,))
    return ("free_string", (_qword("capacity", field[1]) + 1) & MASK64)


def record_loop_teardown(holder):
    """holder: {"records": [[field per record, in FIELDS order], ...],
    "buffer_size": int | None (None = null begin, plain return)}.
    Returns the ordered op list."""
    _pinned_constants()
    if type(holder) is not dict or set(holder) != {
            "records", "buffer_size"} or any(
            type(key) is not str for key in holder):
        raise ValueError("holder is not an exact map: %r" % (holder,))
    if type(holder["records"]) is not list:
        raise ValueError("records is not a list: %r" % (holder["records"],))
    if holder["buffer_size"] is None and holder["records"]:
        raise ValueError("null buffer with a non-empty range")
    ops = []
    for index, record in enumerate(holder["records"]):
        if type(record) is not list:
            raise ValueError("record is not a list: %r" % (record,))
        if len(record) != len(FIELDS):
            raise ValueError("each record holds exactly eleven fields")
        for field_index, field in enumerate(record):
            op = dispose_string(field)
            if isinstance(op, tuple):
                ops.append((index, field_index, op[0], op[1]))
            else:
                ops.append((index, field_index, op))
    if holder["buffer_size"] is not None:
        ops.append(("free_buffer", _qword("buffer_size", holder["buffer_size"])))
    return ops
