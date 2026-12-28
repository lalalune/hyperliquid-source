"""Model of node #115 routine 0x5d52b60: three-stage fallback lookup.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes three arguments: an object pointer in rdi, a
query value in rsi, and an index in rdx. It returns one pointer,
resolved in order:

1. Callee: call 0x5d8ce30 with (query, index) -- the original
   rsi as the first argument and the original rdx as the second.
   A non-null result is returned at once; nothing else is read.
2. Array: read the pointer array at object +0xd10 and take
   entry [index] (8-byte stride, so the index is a pointer
   index, not a byte offset). A non-null entry is returned.
   The index used here is the value saved in rbx before the
   callee call, so it is the same index the callee received,
   even though the callee may clobber rdx.
3. Default: return the pointer at object +0xd08, whatever it
   is -- including null when the default slot itself is null.

The routine writes nothing and makes no other call. The three
returns share one epilogue; the return value is whatever rax
holds at that point.

NOT modelled: what the callee computes from (query, index),
what the object, the array, or the default slot denote, or
behaviour on dangling pointers. A null object raises only
on the miss paths, matching the binary's unconditional
reads of +0xd08/+0xd10 there; on a callee hit the object
is never read, so a null object still returns the callee
result; a null array pointer on the array path raises,
matching the binary's unconditional dereference of that
pointer plus the index. An out-of-range index is not given a
binary behaviour here: the binary reads past the array
unchecked, and the model raises instead.
"""

import numbers

CALLEE = 0x5D8CE30
ARRAY_FIELD_OFFSET = 0xD10
DEFAULT_FIELD_OFFSET = 0xD08
MASK64 = (1 << 64) - 1
# Entry indexes that differ only above bit 60 scale (by 8) to the
# same 64-bit byte offset.
ENTRY_INDEX_MASK = MASK64 >> 3


def _ptr(value, name):
    # Pointer slots/returns are qwords: a wide-zero integer
    # spelling is null; opaque tokens pass through unchanged.
    # A float or complex spelling is neither: 0.0/0j is not the
    # null qword and 1.0/1+0j hashes/compares equal to pointer
    # 1, so it would alias a distinct slot instead of naming one.
    # Decimal/Fraction spellings alias the same way as float/complex.
    if isinstance(value, numbers.Number) and type(value) is not int:
        raise ValueError("%s is not a pointer value" % name)
    if isinstance(value, int) and type(value) is not int:
        # An int subclass is a qword spelling, not an opaque
        # token: a subclass 0 must not pass as a non-null slot.
        raise ValueError("%s is not a pointer value" % name)
    if type(value) is int:
        masked = value & MASK64
        return masked if masked else None
    return value


def _field(obj, name):
    # Only an exact str key is the stored object slot: a
    # str-subclass key hash-equals the documented name, so
    # obj[name] spelled the array/default slot from a field
    # nobody stored under that name. A missing exact field
    # keeps the documented KeyError fault mirroring.
    for key in obj:
        if type(key) is str and key == name:
            return obj[key]
    raise KeyError(name)


def fallback_lookup(obj, query, index, callee):
    """Run the pinned behaviour.

    obj: dict with "array_0xd10" (list of entries, or None)
    and "default_0xd08" (opaque/None).
    query: opaque value passed to the callee as its first
    argument.
    index: integer used as the callee's second argument and as
    the array entry index.
    callee: callable(query, index) -> opaque/None, standing in
    for 0x5d8ce30, which is opaque here.

    Returns the resolved pointer (or None on the default path
    when the default slot is null).
    """
    if type(index) is not int:
        # Exact int only: an int subclass masks through its own
        # __and__, so the callee/array would see another index.
        raise ValueError("index must be an integer")
    # The index arrives in rdx: the callee and the array both see
    # its low qword.
    index &= MASK64
    if type(query) is int:
        query &= MASK64
    elif isinstance(query, numbers.Number):
        # Bool, int-subclass, float and complex spellings never
        # reach the callee as the qword they claim to be.
        raise ValueError("query is not a pointer value")
    if not callable(callee):
        raise ValueError("callee is not callable")
    # Snapshot fallback slots before the callee: it receives
    # only (query, index) and must not rewrite them via obj.
    _snapshot = None
    if type(obj) is dict:
        try:
            _arr = _field(obj, "array_0xd10")
            _dflt = _field(obj, "default_0xd08")
        except KeyError:
            pass
        else:
            _snapshot = (list(_arr) if type(_arr) is list else _arr, _dflt)
    result = _ptr(callee(query, index), "callee result")
    if result is not None:
        return result
    # The object pointer is the rdi qword: a wide-zero spelling
    # is the null object, exactly as _ptr already reads the
    # array, default and callee-result slots in this model.
    if _ptr(obj, "object") is None:
        raise ValueError("null object pointer")
    # The object record is the documented plain dict, read only
    # on this miss path: a list or string object crashes raw on
    # its field read and a dict subclass spells the array and
    # default slots it yields; a missing field keeps its
    # KeyError, mirroring a fault.
    if type(obj) is not dict:
        raise ValueError("object must be an exact dict")
    array = _ptr(_snapshot[0] if _snapshot is not None
                 else _field(obj, "array_0xd10"), "array")
    if array is None:
        raise ValueError("null array pointer at +0xd10")
    # The pointer array at +0xd10 is the documented entry list:
    # a dict aliases it by index, a string yields its characters
    # as entries, a tuple aliases the list shape, and a list
    # subclass spells the entry it yields.
    if type(array) is not list:
        raise ValueError("array must be an exact list")
    # The load at 0x5d52b97 is (%rax,%rbx,8): the scaled offset
    # wraps at 64 bits, so index bits 61-63 do not select the entry.
    # A masked -1 becomes 2**61 - 1: still out of range, raising
    # IndexError from the list rather than wrapping to the end.
    entry = _ptr(array[index & ENTRY_INDEX_MASK], "array entry")
    if entry is not None:
        return entry
    return _ptr(_snapshot[1] if _snapshot is not None
                else _field(obj, "default_0xd08"), "default")
