"""Model of node #115 routine 0x5d507d0: dispose the ten heap
strings of one record.

The routine walks ten string fields, in this order (base offsets
from the record pointer in rdi):

    0x190, 0x170, 0x150, 0x130, 0xd0, 0xb0, 0x80, 0x60, 0x20, 0x00

Each field is one 32-byte string: pointer at +0x00, size at +0x08
(never read by this routine), capacity-or-inline-buffer at +0x10.
For each field the routine compares the pointer with the address
of its own +0x10 slot: equal means the string is inline (SSO) and
nothing is freed; different means the string is heap-allocated and
the routine frees it with delete(pointer, capacity + 1), where the
capacity is read from the +0x10 slot. The last field (+0x00) is
freed by a tail jump to the same delete entry point instead of a
call; the observable effect is identical.

The routine frees only those ten fields. It does not free the
record itself, does not touch any other field (including the
+0x08 size slots and every byte outside the ten fields), and it
does not write anything: after it returns, the freed heap buffers
are gone but the record's pointer/capacity slots are left as they
were. What the record and its strings denote is not claimed.

The model is deliberately data-only: pointers are opaque tokens,
capacities are integers, and a freed buffer is recorded as a
(pointer, size) pair in disposal order. Heap capacity and capacity + 1 use
qword arithmetic. Inline strings leave the capacity slot unread.
The model rejects non-integer heap capacities.
"""

# Disposal order, exactly as the routine walks the fields.
FIELD_OFFSETS = (0x190, 0x170, 0x150, 0x130, 0xD0, 0xB0, 0x80, 0x60,
                 0x20, 0x00)
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read the +0x10 capacity field at native qword width."""
    # Exact int only: an int subclass can lie through __and__
    # about the capacity qword the sized delete is sized by.
    if type(value) is not int:
        raise TypeError("%s must be an integer" % name)
    return value & MASK64


def _field(obj, name, label):
    """Read a modelled field, refusing a deleted slot.

    A field deleted after construction used to crash with a raw
    AttributeError (or KeyError for a dropped fields entry)
    instead of the ValueError every other malformed spelling
    gets. Only the field actually read is checked, so the
    capacity/pointer of an inline string stay unread.
    """
    # Only an exact str key is the documented field: a
    # str-subclass key hash-equal to the field name was found by
    # attribute lookup, so the model read a key that is not the
    # documented field. A missing or respelled field keeps the
    # missing-field ValueError; fields never read stay unread.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        raise ValueError("%s is missing field %s" % (label, name)) from None
    if type(state) is not dict or not any(
            type(key) is str and key == name for key in state):
        raise ValueError("%s is missing field %s" % (label, name))
    return state[name]


class StringField:
    """One 32-byte string field: pointer token, capacity, inline flag.

    inline=True means the pointer equals the address of the field's
    own +0x10 slot, so the routine frees nothing for this field.
    inline=False means a heap string: the routine frees
    (pointer, capacity + 1).
    """

    def __init__(self, pointer, capacity, inline):
        # Capacity is validated only on the heap disposal arm:
        # an inline field's +0x10 slot holds string bytes and is
        # never read as a capacity by this routine.
        self.pointer = pointer
        self.capacity = capacity
        self.inline = inline



def _has_exact_offset(fields, offset):
    # Only an exact int key is the documented field offset: a
    # float or int-subclass key hash-equals the offset, so a bare
    # `in` test spelled a field nobody stored under that offset
    # (the sibling string_dispose_4_115 model already refuses
    # this). Extra unread keys stay unread.
    return any(type(key) is int and key == offset for key in fields)

class Record:
    """The record: a mapping from field offset to StringField.

    Fields outside FIELD_OFFSETS are never read by the routine and
    need not be present.
    """

    def __init__(self, fields):
        # fields is the documented offset->StringField mapping:
        # a dict subclass can lie through __contains__/__getitem__
        # about which field a disposal frees.
        if type(fields) is not dict:
            raise ValueError("fields must be an exact dict")
        for offset in FIELD_OFFSETS:
            if not _has_exact_offset(fields, offset):
                raise ValueError("missing string field %#x" % offset)
        self.fields = fields


def dispose_record_strings(record):
    """Dispose the record's ten strings, in the routine's order.

    Returns the list of (pointer, freed_size) pairs for the heap
    strings, in disposal order. Inline strings contribute nothing.
    The record's own slots are left unchanged, exactly as the
    routine leaves them.
    """
    # The inline flag is the pointer-equality outcome, an exact
    # bool: a truthy "false" skipped every heap free (leaking
    # all ten buffers) and a falsy [] freed an inline SSO
    # buffer. Validate all ten before recording any free, so a
    # malformed later field cannot leave a partial disposal.
    if type(record) is not Record:
        raise ValueError("record must be an exact Record")
    fields = _field(record, "fields", "Record")
    if type(fields) is not dict:
        raise ValueError("fields must be an exact dict")
    # Snapshot every field before recording any free, so a
    # deleted slot on a later offset refuses with nothing freed.
    snapshot = []
    for offset in FIELD_OFFSETS:
        if not _has_exact_offset(fields, offset):
            raise ValueError("missing string field %#x" % offset)
        field = fields[offset]
        if type(field) is not StringField:
            raise ValueError(
                "field at %#x must be an exact StringField" % offset)
        inline = _field(field, "inline", "StringField")
        if type(inline) is not bool:
            raise ValueError(
                "inline flag at %#x must be an exact bool" % offset)
        if inline:
            snapshot.append(None)
            continue
        capacity = _field(field, "capacity", "StringField")
        pointer = _field(field, "pointer", "StringField")
        # The heap pointer token is exact: a null/empty/int/
        # bytes/bool or str-subclass pointer was recorded as a
        # freed buffer the routine never held (the sibling
        # string_dispose_4_115 model already refuses these).
        # Inline pointers stay unread, as the routine leaves them.
        if type(pointer) is not str or not pointer:
            raise ValueError("pointer must be a non-empty exact string")
        try:
            pointer.encode("utf-8")
        except UnicodeEncodeError:
            # A lone surrogate pointer token passed the exact-str
            # check and was recorded as a freed buffer in text
            # that cannot be written as UTF-8. Inline pointers
            # stay unread, as the routine leaves them.
            raise ValueError("pointer must be exact UTF-8 text")
        snapshot.append((pointer,
                         (_qword("capacity", capacity) + 1) & MASK64))
    return [entry for entry in snapshot if entry is not None]
