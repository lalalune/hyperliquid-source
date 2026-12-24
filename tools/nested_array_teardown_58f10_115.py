#!/usr/bin/env python3
"""Model of node #115 routine 0x5d58f10 (FDE 0x5d58f10..0x5d58fab).

Nested array teardown that frees its own inner holder:

1. The holder in rdi points at an inner object: inner = [holder].
   A null inner returns plainly with nothing freed.
2. Array phase: the inner object holds a vector-like triple of
   8-byte pointers (begin +0x00, end +0x08, capacity end +0x10).
   The loop walks [begin, end): each element is a pointer to a
   0x20-byte struct. A null element pointer is skipped. Otherwise
   the string at element+0x00 is disposed first when its pointer
   differs from element+0x10: sized delete (pointer, capacity + 1)
   where capacity lives at element+0x10, through the _ZdlPvm PLT
   at 0x63f0d80. The element struct itself is then freed with a
   sized delete of exactly 0x20 through the same PLT.
3. Buffer phase: a nonempty walk reloads begin. When it is
   non-null the array buffer is freed with a sized delete of
   (capacity end - begin) bytes, capacity end read from
   inner+0x10. A null begin skips this free.
4. Exit: the inner object itself is freed with a sized delete of
   exactly 0x18 via a tail jump to the same PLT. The outer holder
   in rdi is never freed, and no canary check is performed.

Preconditions (matching the binary's assumptions): the array
range is well-formed, element pointers are either null or point
at 0x20-byte structs, and the capacity end is at or past begin.
"""

ELEMENT_SIZE = 0x20
INNER_SIZE = 0x18
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _begin_nonnull(holder):
    try:
        value = holder["begin_nonnull"]
    except KeyError:
        raise ValueError("holder is missing 'begin_nonnull'")
    if type(value) is not bool:
        raise ValueError("begin_nonnull must be a bool")
    return value


def _pinned(name, expected):
    # ELEMENT_SIZE is the 0x20 sized-delete size routine 0x5d58f10 frees
    # every element struct with, INNER_SIZE the 0x18 tail sized delete
    # of the inner object, and MASK64 the qword width the capacity and
    # buffer sizes wrap at: rebound or deleted, another free size or
    # width passed as the recorded teardown.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('ELEMENT_SIZE', 0x20)
    _pinned('INNER_SIZE', 0x18)
    _pinned('MASK64', 0xffffffffffffffff)

def nested_array_teardown(holder):
    """holder: None (inner null), or {"elements": [...],
    "begin_nonnull": bool, "buffer_bytes": int}. Each element is
    None or {"string_alloc": bool, "capacity": int} where
    string_alloc means the string pointer differs from
    element+0x10. Returns the ordered op list."""
    # The inner pointer at [holder+0x00] is a qword: a plain 0
    # (or 2**64 wrapping to it) is the same null inner that
    # returns plainly, not only None -- as the buffer-inner
    # (0x5d58ed0) and chunked-array (0x5d58fb0) sibling models
    # already read it. Exact ints only, so an int subclass whose
    # __and__ masks to zero cannot spell the null.
    _pinned_constants()
    if holder is None or (type(holder) is int
                          and holder & MASK64 == 0):
        return []
    # Exact dict only, as the element maps already require: a
    # dict subclass can lie through __getitem__ and change its
    # answers between the elements/begin_nonnull reads and the
    # buffer_bytes reload, spelling a holder the routine never
    # held (e.g. begin_nonnull flipping on the second read).
    if type(holder) is not dict:
        raise ValueError("holder is not a map")
    try:
        elements = holder["elements"]
    except KeyError:
        raise ValueError("holder is missing 'elements'")
    if type(elements) is not list:
        raise ValueError("elements is not a list")
    begin = _begin_nonnull(holder)
    ops = []
    walked = False
    for element in elements:
        if not begin:
            raise ValueError("null begin with elements")
        walked = True
        if element is None:
            continue
        if type(element) is not dict or not {
                "string_alloc"} <= set(element) <= {
                "string_alloc", "capacity"} or any(
                type(key) is not str for key in element):
            raise ValueError("element is not an exact map")
        if type(element["string_alloc"]) is not bool:
            raise ValueError("string_alloc must be a bool")
        if element["string_alloc"]:
            if "capacity" not in element:
                raise ValueError("element is missing 'capacity'")
            capacity = _qword("capacity", element["capacity"])
            ops.append(("free_string", (capacity + 1) & MASK64))
        ops.append(("free_element", ELEMENT_SIZE))
    # The empty branch at 0x5d58f31 bypasses the reload at 0x5d58f70.
    if walked:
        begin = _begin_nonnull(holder)
    if begin:
        try:
            buffer_bytes = holder["buffer_bytes"]
        except KeyError:
            raise ValueError("holder is missing 'buffer_bytes'")
        size = _qword("buffer_bytes", buffer_bytes)
        ops.append(("free_buffer", size))
    ops.append(("free_inner", INNER_SIZE))
    return ops
