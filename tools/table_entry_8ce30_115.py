"""Model of node #115 routine 0x5d8ce30: indexed table entry.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes two arguments: an owner object pointer in rdi
and an index in rsi. It returns one qword:

1. Table bounds: load the table base from owner +0x988 and the
   table end from owner +0x990. If the two are equal, the table
   is empty: return null at once, without reading any entry.
2. Entry load: otherwise return the qword at base + index * 16
   -- the first qword of the index-th 16-byte entry. The product
   is ``shl $0x4,%rsi`` (0x5d8ce44), so it wraps mod 2**64.

The routine writes nothing and makes no call. Its one consumer
is the fallback lookup at 0x5d52b60, which calls it at site
0x5d52b76 after moving its own rsi into rdi and its rdx into
rsi, and returns a non-null result at once.

NOT modelled: what the owner object, the table, or the returned
entry qword denote, or what the 16-byte entries contain past
their first qword. The model represents the two table slots by
object identity: the caller passes the same object for both
fields exactly when the binary's two slots hold the same
pointer, and distinct objects otherwise. A null owner raises,
matching the binary's unconditional reads of +0x988/+0x990.
An out-of-range or negative index is not given a binary
behaviour here: the binary reads past the table unchecked, and
the model raises instead.
"""

from decimal import Decimal
from fractions import Fraction

TABLE_BEGIN_OFFSET = 0x988
TABLE_END_OFFSET = 0x990
ENTRY_STRIDE = 16
CONSUMER_ROUTINE = 0x5D52B60
CONSUMER_SITE = 0x5D52B76


def _field(owner, name):
    # Only an exact str key is the stored table slot: a
    # str-subclass key hash-equals the documented name, so
    # owner[name] spelled the +0x988/+0x990 pointer from a
    # slot nobody stored under that name (including spelling
    # an empty table). A missing exact slot keeps KeyError.
    for key in owner:
        if type(key) is str and key == name:
            return owner[key]
    raise KeyError(name)


def table_entry(owner, index):
    """Run the pinned behaviour.

    owner: dict with "table_begin_0x988" (list of entry qwords,
    or None) and "table_end_0x990" (the same object as the
    begin list exactly when the binary's slots are equal, or
    None). Each list element stands for the first qword of one
    16-byte entry.
    index: integer entry index.

    Returns the entry qword, or None when the table is empty.
    """
    # The owner is a pointer: None and any qword-zero spelling
    # are the null owner the binary would dereference.
    if isinstance(owner, bool):
        raise ValueError("owner pointer must not be a bool")
    if owner is None or (isinstance(owner, int)
                         and int.__and__(owner, (1 << 64) - 1) == 0):
        raise ValueError("null owner pointer")
    # The owner slots are plain dict fields. A dict subclass whose
    # __getitem__ disagrees with its stored slots feeds the empty
    # test and the entry load pointers that were never stored, and
    # any other shape (list, str, a nonzero integer spelling) is
    # not the owner object at all.
    if type(owner) is not dict:
        raise ValueError("owner must be the exact dict of table slots")
    begin = _field(owner, "table_begin_0x988")
    end = _field(owner, "table_end_0x990")
    # The owner is exactly the two documented slots: a foreign
    # key hides beside the shape the routine reads, so the
    # lookup would run over an object that is not the modelled
    # owner. Checked after _field so a str-subclass spelling of
    # a slot name keeps its KeyError.
    if set(owner) != {"table_begin_0x988", "table_end_0x990"}:
        raise ValueError("owner must hold exactly the two table slots")
    # Both slots are documented as a list of entry qwords or
    # None. The empty test below ran before the base check, so
    # the same str/int/bool object in both slots spelled an
    # empty table and returned null, and a distinct non-list
    # end spelled a non-empty table whose entry then loaded.
    if (begin is not None and type(begin) is not list) or \
            (end is not None and type(end) is not list):
        raise ValueError(
            "table slots must be lists of entry qwords or None")
    if begin is end:
        return None
    if begin is None:
        raise ValueError("null table base with a non-equal end")
    # The base is the documented list of entry qwords. Indexing
    # alone aliases other shapes: a str base returns a character,
    # bytes a byte value, and a dict its value at the index key --
    # none of which is an entry load.
    if type(begin) is not list:
        raise ValueError("table base must be a list of entry qwords")
    # Exact integer only: an int subclass with a lying __and__
    # would alias the rsi qword to a different entry below.
    if type(index) is not int:
        raise ValueError("index must be an exact integer")
    # The index arrives in rsi: read at qword width (-1 is the
    # maximum qword, still out of range for any real table).
    index &= (1 << 64) - 1
    # 0x5d8ce44 is ``shl $0x4,%rsi``: the byte offset is a qword, so
    # the top four index bits are shifted out and 2**60 + n loads
    # entry n.
    # ENTRY_STRIDE is the native 16-byte entry size the shl
    # encodes: rebound to 0 the load divided by zero raw, and
    # a wide stride wrapped the offset onto the wrong entry.
    if type(globals().get("ENTRY_STRIDE")) is not int or \
            globals().get("ENTRY_STRIDE") != 16:
        raise ValueError("entry stride constant is not 16")
    offset = (index * ENTRY_STRIDE) & ((1 << 64) - 1)
    try:
        entry = begin[offset // ENTRY_STRIDE]
    except IndexError:
        raise ValueError("index out of range")
    # The entry load is one qword: an integer entry reads at
    # 64-bit width (wide spellings wrap, a bool must not alias
    # 1); opaque non-integer entry tokens pass through unchanged.
    if type(entry) is int:
        return entry & ((1 << 64) - 1)
    # A bool or int/str subclass entry is not the loaded qword or
    # an opaque token: its __and__/__eq__ can invent the value the
    # consumer then trusts. A float/complex/Decimal/Fraction
    # entry does the same through numeric equality (1.0, 1+0j,
    # Decimal(1) and Fraction(1, 1) all compare equal to the
    # qword 1, and Decimal(0) to the null qword). Other opaque
    # tokens pass through.
    if isinstance(entry, (int, str, float, complex, Decimal,
                          Fraction)) \
            and type(entry) is not str:
        raise ValueError("entry must be an exact qword or opaque token")
    return entry
