"""Model of node #115 record copy, 0x5d4fce0..0x5d4fd97 (RE-001).

The routine copies one small record (rdi = destination, rsi = source,
returns void): a u32 field at +0x00, a u16 field at +0x04, and a heap
C-string pointer at +0x08 that is replaced by a fresh clone of the
source string (clone callee 0x61cf610..0x61cf64f: strlen, operator
new[] of length + 1, __strncpy_chk of length + 1 bytes). Bytes at
+0x06..+0x07 are never read or written.

Order pinned from the disassembly: the two scalar fields are copied,
then destination +0x08 is zeroed (dropping any prior destination
string WITHOUT a delete), then, only when the source string is
non-null, the clone runs and its pointer is stored. The post-clone
delete[] check reads the stack slot after it was zeroed, so it is
dead on the normal path; the landing-pad cleanup delete is likewise
vacuous because destination +0x08 is zero throughout the throwing
window. Both are modelled as no-ops and stated as observations, not
as separate behaviors.

A record is a dict with keys 'field32' (int), 'field16' (int),
'pad' (opaque value for bytes +0x06..+0x07, preserved untouched)
and 'text' (None, or an allocation id in the tracker). The tracker
is a dict with 'strings' (id -> str) and 'freed' (set of ids); the
model never frees, mirroring the routine. Null destination or source
raises NullRecordError: a model-only guard, not a binary claim (the
binary dereferences both pointers with no check).
"""


MASK64 = (1 << 64) - 1


def _is_null_pointer(value):
    # The +0x08 string field has observed target null tests.
    # Wide-zero integer spellings take that null arm; opaque
    # allocation ids stay live. Top-level record arguments are
    # deliberately excluded: the binary dereferences them unchecked.
    return value is None or (type(value) is int
                             and value & MASK64 == 0)

def _field(record, name):
    # A str-subclass key hash/eq-matches the documented field name,
    # so plain subscript would copy the field from a key that is
    # not the field name. Only an exact str key spells the field;
    # a missing one keeps KeyError.
    if not any(type(key) is str and key == name for key in record):
        raise KeyError(name)
    return record[name]


def _optional_field(record, name):
    # Like _field for a field whose absence is the null spelling:
    # absent reads as None, but a respelled key refuses instead
    # of spelling the field through .get().
    if any(type(key) is str and key == name for key in record):
        return record[name]
    if any(key == name for key in record):
        raise ValueError("%s key is not an exact str" % name)
    return None


def _check_store_key(record, name):
    # A pre-existing respelled key would keep the store under that
    # spelling (the exact-key store lands in the same slot).
    if any(key == name and type(key) is not str for key in record):
        raise ValueError("%s key is not an exact str" % name)


def _strings(tracker):
    # The tracker's string table is stored under the exact
    # "strings" key; a respelled key spells no table.
    if type(tracker) is not dict or not any(
            type(key) is str and key == "strings" for key in tracker) \
            or type(tracker["strings"]) is not dict:
        raise ValueError(
            "tracker and its strings must be exact dicts")
    return tracker["strings"]


class NullRecordError(ValueError):
    """Raised when the model is given a null record pointer."""


def clone_string(text, tracker):
    """The 0x61cf610 clone: strlen + new[] + strncpy_chk of len + 1.

    Returns a fresh id for the prefix preceding the first NUL.
    """
    # The id must be fresh: len() alone collides when the tracker was
    # seeded with non-contiguous ids (e.g. only "alloc1" present), which
    # would alias the clone to a live string and overwrite its entry.
    if type(text) is not str:
        raise ValueError("cloned text must be a string")
    # Exact tracker/strings only: a dict subclass lying through
    # __contains__/__getitem__ could spell a tracked string or
    # swallow the clone's fresh allocation entry.
    strings = _strings(tracker)
    suffix = len(strings)
    new_id = f"alloc{suffix}"
    while new_id in strings:
        suffix += 1
        new_id = f"alloc{suffix}"
    strings[new_id] = text.partition("\0")[0]
    return new_id


def copy_record(dest, src, tracker):
    """Copy src into dest following 0x5d4fce0 exactly.

    Returns a dict with 'dropped_old' (the prior destination string
    allocation id, or None) and 'freed' (always []: the routine frees
    nothing on the normal path, including the dropped old string).
    """
    if dest is None or src is None:
        raise NullRecordError("record copy on a null record pointer")
    # Exact dest/src/tracker only: a dict subclass lying through
    # get()/__getitem__ could spell the source fields or text,
    # swallow the destination writes through __setitem__ while
    # the copy reported them stored, or spell/swallow the
    # tracker's string table. Refused before any write.
    if type(dest) is not dict or type(src) is not dict:
        raise ValueError(
            "dest, src, tracker and its strings must be exact dicts")
    strings = _strings(tracker)
    # Native widths: mov (%rsi),%eax / mov %eax,(%rdi) for the u32
    # and movzwl 0x4(%rsi),%eax / mov %ax,0x4(%rdi) for the u16, so
    # bits above the field width never reach the destination. Both
    # fields are read as exact integers before any write: a bool or
    # non-integer must not alias the native operand (True as 1) or
    # crash with TypeError, and a rejected field16 must not leave
    # field32 already copied into the destination.
    field32 = _field(src, "field32")
    field16 = _field(src, "field16")
    if type(field32) is not int:
        raise ValueError("field32 must be an exact integer")
    if type(field16) is not int:
        raise ValueError("field16 must be an exact integer")
    src_text = None if dest is src \
        or _is_null_pointer(_optional_field(src, "text")) \
        else _optional_field(src, "text")
    cloned_text = None
    if src_text is not None:
        if type(src_text) is not str or not any(
                type(key) is str and key == src_text
                for key in strings):
            raise ValueError("source text is not a tracked string")
        cloned_text = strings[src_text]
        if type(cloned_text) is not str:
            raise ValueError("source text is not a tracked string")
    # Refuse respelled destination store keys before any write,
    # so a refused copy leaves the destination untouched.
    for name in ("field32", "field16", "text"):
        _check_store_key(dest, name)
    # The dropped +0x08 pointer is a qword like the source one:
    # an exact-int spelling is reported at 64-bit width (so
    # 2**64 + 5 drops pointer 5 and -1 drops 2**64 - 1), a
    # bool/int-subclass must not alias a pointer, and opaque
    # allocation ids pass through unchanged. Read before any
    # write, so a refused spelling leaves dest untouched.
    old_text = _optional_field(dest, "text")
    if _is_null_pointer(old_text):
        dropped_old = None
    elif type(old_text) is int:
        # Masked zero is the null pointer, like 0 / 2**64.
        dropped_old = (old_text & MASK64) or None
    elif isinstance(old_text, int):
        raise ValueError(
            "destination text pointer must be an exact integer")
    else:
        dropped_old = old_text
    dest["field32"] = field32 & 0xFFFFFFFF
    dest["field16"] = field16 & 0xFFFF
    # Prologue zero: the prior destination string is dropped here,
    # with no delete, before the clone runs.
    dest["text"] = None
    if src_text is not None:
        dest["text"] = clone_string(cloned_text, tracker)
    # Post-clone delete[] check: reads a zeroed stack slot, dead.
    return {"dropped_old": dropped_old, "freed": []}
