#!/usr/bin/env python3
"""Model of node #115 routine 0x5d59e00 (FDE 0x5d59e00..0x5d5a1fe).

Record-vector destructor:

1. The holder in rdi is a vector triple: begin at holder+0x00, end
   at holder+0x08, capacity end at holder+0x10. Records are
   0x300 bytes; the loop walks [begin, end) in steps of 0x300.
   An empty range skips the loop. A null begin returns plainly
   with nothing freed.
2. Per record, thirteen phases run in a fixed order:
   (1) inlined refcounted release at +0x2f8, (2) the same at
   +0x2e8, (3) string-vector teardown at +0x2c8/+0x2d0/+0x2d8,
   (4) refcounted-pointer release at +0x2c0 via helper 0x5d350c0,
   (5) inlined refcounted release at +0x298, (6) helper release
   at +0x210, (7) helper release at +0x1f8, (8) helper release
   at +0x1d8, (9) shared-pointer vector teardown at
   +0x138/+0x140/+0x148, (10) helper release at +0x130,
   (11) plain buffer free at +0xb0/+0xc0, (12) plain buffer
   free at +0x70/+0x80, (13) helper release at +0x58.
3. Exit: the outer buffer is freed with a sized delete of
   ([holder+0x00], [holder+0x10] - [holder+0x00]) through the
   _ZdlPvm PLT at 0x63f0d80. The holder itself is never freed.

Refcounted release contract (shared by the inlined releases, the
shared-vector elements and helper 0x5d350c0): a null control
pointer skips; a count qword equal to the sentinel 0x100000001 or
a low dword (use count) of 1 destroys (virtual dispatch); any other
count decrements. The plain-vs-atomic choice (flag byte at 0x64ed290)
does not change the observable op.

Inputs are abstract: a control pointer is None or its count
(int); a string element is {"inline": bool, "capacity": int};
a buffer span is None (null begin, no free) or its byte size.
"""
def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



SENTINEL = 0x100000001
RECORD_STRIDE = 0x300
DELETE_PLT = 0x63F0D80

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def release(ctrl):
    """Release outcome for one refcounted control pointer.

    ctrl: None, or the count at control+0x08 (for helper releases,
    the count at pointer+0x08). Returns "skip", "decrement" or
    "destroy".
    """
    if ctrl is None:
        return "skip"
    ctrl = _qword("count", ctrl)
    # Only the sentinel compare is qword-wide. The decrement is
    # 32-bit (`mov 0x8(%rbx),%eax` / `lock xadd %eax`) and destroys on
    # `cmp $0x1,%eax` (0x5d59e6e, 0x5d59ead, 0x5d59f5b, 0x5d59fbb;
    # helper 0x5d350ec), whatever the weak count at +0x0c holds.
    if ctrl == SENTINEL or (ctrl & MASK32) == 1:
        return "destroy"
    return "decrement"


def _census_heap_elements(elements, seen):
    """Refuse one heap string element filed in two slots.

    An element dict models one 0x28-byte string slot; the same
    heap element in two slots would emit its sized free twice.
    A shared inline element frees nothing and stays a no-op.
    Malformed elements are left for the caller's own validation.
    """
    for el in elements:
        # Only an exact str "inline" key spells the short-form
        # flag; a respelled key is left for the caller's own
        # validation to refuse, not censused as a heap slot.
        if type(el) is dict and any(
                type(key) is str and key == "inline"
                for key in el) and el["inline"] is False:
            if id(el) in seen:
                raise ValueError(
                    "heap string element aliased into two slots")
            seen.add(id(el))


def string_vector(elements, buffer_size):
    """Phase 3: 0x28-byte elements; short-form string rule.

    elements: [{"inline": bool, "capacity": int}]. buffer_size:
    None (null begin, no buffer free) or the span
    [record+0x2d8] - [record+0x2c8].
    """
    if type(elements) is not list:
        raise ValueError("elements must be an exact list")
    _census_heap_elements(elements, set())
    ops = []
    for el in elements:
        if type(el) is not dict or set(el) != {"inline", "capacity"} or any(
                type(key) is not str for key in el):
            raise ValueError("string element must carry exactly "
                             "'inline' and 'capacity'")
        if type(el["inline"]) is not bool:
            raise ValueError("inline must be an exact bool")
        if not el["inline"]:
            ops.append(("free_string",
                        (_qword("capacity", el["capacity"]) + 1) & MASK64))
    if buffer_size is not None:
        ops.append(("free_buffer", _qword("buffer_size", buffer_size)))
    return ops


def shared_vector(elements, buffer_size):
    """Phase 9: 0x10-byte elements; control block at element+0x08.

    elements: control counts or None. buffer_size: None or the
    span [record+0x148] - [record+0x138].
    """
    if type(elements) is not list:
        raise ValueError("elements must be an exact list")
    ops = []
    for ctrl in elements:
        outcome = release(ctrl)
        if outcome != "skip":
            ops.append(("release", outcome))
    if buffer_size is not None:
        ops.append(("free_buffer", _qword("buffer_size", buffer_size)))
    return ops


def destroy_record(rec):
    """Ordered ops for one 0x300-byte record.

    rec keys: "inlined" {field: ctrl}, "strings" (elements,
    buffer_size), "helpers" {field: ptr-or-None}, "shared"
    (elements, buffer_size), "plain" {field: size-or-None},
    "last" (ptr-or-None for +0x58). Helper fields are +0x2c0,
    +0x210, +0x1f8, +0x1d8, +0x130 in phase order; "last" is
    phase 13.
    """
    # A str-subclass key hash/eq-matches a member name, so the
    # key-set pin alone would read the six members (and the
    # nested field names below, via .get()) from keys that are
    # not the documented field names. Only exact str keys spell
    # them; an absent optional field still spells its skip.
    if type(rec) is not dict or set(rec) != {
            "inlined", "strings", "helpers", "shared", "plain", "last"} or any(
            type(key) is not str for key in rec):
        raise ValueError("record must carry exactly its six members")
    for member, fields in (
            ("inlined", {"0x2f8", "0x2e8", "0x298"}),
            ("helpers", {"0x2c0", "0x210", "0x1f8", "0x1d8", "0x130"}),
            ("plain", {"0xb0", "0x70"})):
        if type(rec[member]) is not dict or \
                not set(rec[member]) <= fields or any(
                    type(key) is not str for key in rec[member]):
            raise ValueError("%s carries an unknown field" % member)
    for member in ("strings", "shared"):
        if type(rec[member]) is not tuple or len(rec[member]) != 2:
            raise ValueError("%s must be an exact "
                             "(elements, buffer_size) pair" % member)
    ops = []
    for field in ("0x2f8", "0x2e8"):
        outcome = release(_get_strict(rec["inlined"], field))
        if outcome != "skip":
            ops.append(("release", field, outcome))
    ops.extend(string_vector(*rec["strings"]))
    for field in ("0x2c0",):
        outcome = release(_get_strict(rec["helpers"], field))
        if outcome != "skip":
            ops.append(("release", field, outcome))
    outcome = release(rec["inlined"].get("0x298"))
    if outcome != "skip":
        ops.append(("release", "0x298", outcome))
    for field in ("0x210", "0x1f8", "0x1d8"):
        outcome = release(_get_strict(rec["helpers"], field))
        if outcome != "skip":
            ops.append(("release", field, outcome))
    ops.extend(shared_vector(*rec["shared"]))
    outcome = release(rec["helpers"].get("0x130"))
    if outcome != "skip":
        ops.append(("release", "0x130", outcome))
    for field in ("0xb0", "0x70"):
        size = _get_strict(rec["plain"], field)
        if size is not None:
            ops.append(("free_buffer", field, _qword("size", size)))
    outcome = release(rec.get("last"))
    if outcome != "skip":
        ops.append(("release", "0x58", outcome))
    return ops


def empty_record():
    """A record whose every member is null/empty."""
    return {
        "inlined": {},
        "strings": ([], None),
        "helpers": {},
        "shared": ([], None),
        "plain": {},
        "last": None,
    }


def destroy_vector(records, outer_buffer_size):
    """Destroy every record, then free the outer buffer.

    records: list of record dicts. outer_buffer_size: None (null
    begin, plain return) or the span [holder+0x10] - [holder+0x00].
    """
    if outer_buffer_size is None:
        # Null begin: plain return, records are never walked and the
        # outer buffer is not freed (the None contract the sibling
        # helpers keep).
        return []
    # Validate the outer size before walking any record, so a
    # malformed size refuses without destroying records first.
    outer_size = _qword("outer_buffer_size", outer_buffer_size)
    if type(records) is not list:
        raise ValueError("records must be an exact list")
    # Census before destroying anything: one record dict models
    # one 0x300-byte slot, so the same record filed twice would
    # run all thirteen phases (and every free in them) twice;
    # the same heap string element across two records would
    # likewise free its buffer twice.
    seen_records = set()
    seen_heap = set()
    for rec in records:
        if type(rec) is dict:
            if id(rec) in seen_records:
                raise ValueError("record aliased into two slots")
            seen_records.add(id(rec))
            strings = rec.get("strings")
            if type(strings) is tuple and len(strings) == 2 \
                    and type(strings[0]) is list:
                _census_heap_elements(strings[0], seen_heap)
    ops = []
    for rec in records:
        ops.extend(destroy_record(rec))
    ops.append(("free_outer_buffer", outer_size))
    return ops
