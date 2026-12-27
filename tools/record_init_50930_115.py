"""Model of node #115 routine 0x5d50930: initialize one record in place.

The routine takes one argument, the destination record pointer in
rdi, makes no calls, and writes only constants: no input besides
the pointer is read. The writes, in the order the routine issues
them (offset: width = value):

    +0x00: 8 = 0, +0x08: 2 = 0, +0x0a: 1 = 0, +0x0c: 4 = 4,
    +0x10: 1 = 0, +0x18: 16 = 0, +0x28: 16 = 0, +0x38: 16 = 0,
    +0x48: 8 = 0, +0x50: 2 = 0x100, +0x58: 8 = 0,
    +0x60: 8 = 0x00ffffffffffffff, +0x68: 4 = 0, +0x6c: 2 = 0,
    +0x70: 8 = 0, +0x78: 4 = 0, +0x7c: 2 = 0, +0x80: 8 = 0,
    +0xf0: 16 = 0

Bytes inside 0x00..0x100 that the routine never touches keep their
previous value: 0x0b, 0x11..0x17, 0x52..0x57, 0x6e..0x6f,
0x7e..0x7f, 0x88..0xef. Nothing outside 0x00..0x100 is written.
At ret, rax still holds 0x00ffffffffffffff; whether any caller
reads that register value is not claimed.

The model is data-only: the record is an exact mutable bytearray of
at least 0x100 bytes (a subclass could alias __len__/__setitem__,
so the length gate and the 16-byte slice writes would not read or
write the record that was spelled). It raises on a short buffer
as a model safety property, not a binary claim (the binary's behaviour for a null
or short destination is not claimed).
"""


RECORD_SIZE = 0x100

# (offset, width, value) in the order the routine issues the writes.
WRITES = (
    (0x00, 8, 0),
    (0x08, 2, 0),
    (0x0A, 1, 0),
    (0x0C, 4, 4),
    (0x10, 1, 0),
    (0x18, 16, 0),
    (0x28, 16, 0),
    (0x38, 16, 0),
    (0x48, 8, 0),
    (0x50, 2, 0x100),
    (0x58, 8, 0),
    (0x60, 8, 0x00FFFFFFFFFFFFFF),
    (0x68, 4, 0),
    (0x6C, 2, 0),
    (0x70, 8, 0),
    (0x78, 4, 0),
    (0x7C, 2, 0),
    (0x80, 8, 0),
    (0xF0, 16, 0),
)

# Byte ranges inside 0x00..0x100 that the routine never touches.
UNTOUCHED = (
    (0x0B, 0x0C),
    (0x11, 0x18),
    (0x52, 0x58),
    (0x6E, 0x70),
    (0x7E, 0x80),
    (0x88, 0xF0),
)

RETURN_RAX = 0x00FFFFFFFFFFFFFF


def initialize_record(record):
    """Apply the routine's writes to a bytearray of >= 0x100 bytes.

    Returns RETURN_RAX, the value left in rax at ret. Untouched
    bytes are preserved exactly.
    """
    if type(record) is not bytearray:
        raise TypeError("record must be an exact bytearray")
    # The write table, record size, untouched ranges and rax
    # value are the routine's pinned constants: a rebound
    # WRITES issued writes the routine never makes, a shrunken
    # RECORD_SIZE let a short buffer take partial writes
    # before crashing raw, and a rebound RETURN_RAX reported
    # a rax the routine never leaves. Refused before any byte
    # is written; bool entries cannot alias the exact integer
    # table. The writes themselves go through int.to_bytes on
    # the pinned exact ints, not the module-global struct:
    # a rebound struct.pack_into wrote wrong bytes and could
    # raise mid-table, leaving a partial record.
    writes = globals().get("WRITES")
    untouched = globals().get("UNTOUCHED")
    if type(globals().get("RECORD_SIZE")) is not int or \
            globals().get("RECORD_SIZE") != 0x100 or \
            type(globals().get("RETURN_RAX")) is not int or \
            globals().get("RETURN_RAX") != 0x00FFFFFFFFFFFFFF or \
            type(writes) is not tuple or \
            any(type(entry) is not tuple or len(entry) != 3 or
                any(type(part) is not int for part in entry)
                for entry in writes) or \
            type(untouched) is not tuple or \
            any(type(entry) is not tuple or len(entry) != 2 or
                any(type(part) is not int for part in entry)
                for entry in untouched) or \
            untouched != ((0x0B, 0x0C), (0x11, 0x18),
                          (0x52, 0x58), (0x6E, 0x70),
                          (0x7E, 0x80), (0x88, 0xF0)) or \
            writes != (
                (0x00, 8, 0), (0x08, 2, 0), (0x0A, 1, 0),
                (0x0C, 4, 4), (0x10, 1, 0), (0x18, 16, 0),
                (0x28, 16, 0), (0x38, 16, 0), (0x48, 8, 0),
                (0x50, 2, 0x100), (0x58, 8, 0),
                (0x60, 8, 0x00FFFFFFFFFFFFFF), (0x68, 4, 0),
                (0x6C, 2, 0), (0x70, 8, 0), (0x78, 4, 0),
                (0x7C, 2, 0), (0x80, 8, 0), (0xF0, 16, 0)):
        raise ValueError("record constants are not the pinned writes")
    if len(record) < 0x100:
        raise ValueError("record must be at least 0x100 bytes")
    # Use the validated local table and literal size/rax, not
    # the module globals again: a rebind landing after the
    # pin check (another thread, or a callback during the
    # writes) must not change what is written or returned.
    for offset, width, value in writes:
        record[offset:offset + width] = value.to_bytes(width, "little")
    return 0x00FFFFFFFFFFFFFF
