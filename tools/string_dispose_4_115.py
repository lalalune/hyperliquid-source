"""Model of node #115 routine 0x5d506b0: dispose the four heap
strings of one record.

The routine walks four string fields, in this order (base offsets
from the record pointer in rdi):

    0xf8, 0xd8, 0x48, 0x28

Each field is one 32-byte string: pointer at +0x00, size at +0x08
(never read by this routine), capacity-or-inline-buffer at +0x10.
For each field the routine compares the pointer with the address
of its own +0x10 slot: equal means the string is inline (SSO) and
nothing is freed; different means the string is heap-allocated and
the routine frees it with delete(pointer, capacity + 1), where the
capacity is read from the +0x10 slot. The last field (+0x28) is
freed by a tail jump to the same delete entry point instead of a
call; the observable effect is identical.

The routine frees only those four fields. It does not free the
record itself, does not touch any other field (including the
+0x08 size slots and every byte outside the four fields), and it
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
FIELD_OFFSETS = (0xF8, 0xD8, 0x48, 0x28)
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read the +0x10 capacity field at native qword width."""
    # Exact int only: an int subclass lying through __and__
    # could invent the capacity the sized delete is passed.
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
    # documented field (the sibling string_dispose_10_115 model
    # already refuses this). A missing or respelled field keeps
    # the missing-field ValueError; fields never read stay unread.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        raise ValueError("%s is missing field %r" % (label, name)) from None
    if type(state) is not dict or not any(
            type(key) is str and key == name for key in state):
        raise ValueError("%s is missing field %r" % (label, name))
    return state[name]


def _has_exact_offset(fields, offset):
    # Only an exact int key is the documented field offset: a
    # float (248.0) or int-subclass key hash-equals the offset,
    # so a bare `in` test spelled a field nobody stored under
    # that offset. Extra unread keys stay unread.
    return any(type(key) is int and key == offset for key in fields)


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


class Record:
    """The record: a mapping from field offset to StringField.

    Fields outside FIELD_OFFSETS are never read by the routine and
    need not be present.
    """

    def __init__(self, fields):
        # Exact dict only: a subclass lying through __contains__/
        # __getitem__ could spell a field slot the record does
        # not hold.
        if type(fields) is not dict:
            raise ValueError("fields must be an exact dict")
        for offset in FIELD_OFFSETS:
            if not _has_exact_offset(fields, offset):
                raise ValueError("missing string field %#x" % offset)
        self.fields = fields


def dispose_record_strings(record):
    """Dispose the record's four strings, in the routine's order.

    Returns the list of (pointer, freed_size) pairs for the heap
    strings, in disposal order. Inline strings contribute nothing.
    The record's own slots are left unchanged, exactly as the
    routine leaves them.
    """
    # Exact Record/StringField only: a subclass lying through
    # properties could spell an inline string over a heap one
    # (skipping its delete) or invent the pointer/capacity the
    # delete is passed. Validate every field before disposing
    # any, so a lying later field cannot leave earlier frees
    # reported for a refused record. Inline capacities and
    # pointers stay unread, as the routine leaves them.
    if type(record) is not Record:
        raise ValueError("record must be an exact Record with an exact fields dict")
    fields = _field(record, "fields", "Record")
    if type(fields) is not dict:
        raise ValueError("record must be an exact Record with an exact fields dict")
    plan = []
    seen_pointers = set()
    for offset in FIELD_OFFSETS:
        if not _has_exact_offset(fields, offset):
            raise ValueError("missing string field %#x" % offset)
        field = fields[offset]
        if type(field) is not StringField:
            raise ValueError("field must be an exact StringField")
        inline = _field(field, "inline", "StringField")
        if type(inline) is not bool:
            raise ValueError("inline must be an exact bool")
        if inline:
            continue
        pointer = _field(field, "pointer", "StringField")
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
        capacity = _field(field, "capacity", "StringField")
        # The four fields are distinct std::string objects, so
        # two heap fields naming the same pointer token spell
        # one allocation owned twice: the plan freed that
        # buffer twice, a double delete no run of the routine
        # produces. Refuse the repeated heap pointer during
        # validation, before any free is reported; inline
        # pointers stay unread and shareable.
        if pointer in seen_pointers:
            raise ValueError("heap string pointer freed twice")
        seen_pointers.add(pointer)
        plan.append((pointer,
                     (_qword("capacity", capacity) + 1) & MASK64))
    return plan
