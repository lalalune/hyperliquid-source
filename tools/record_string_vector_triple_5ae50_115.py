"""Model of node #115 routine 0x5d5ae50: destructor of a vector of
0x70-byte records, each holding three string-vectors.

Holder layout (vector triple): begin at +0x00, end at +0x08,
capacity end at +0x10. The outer loop walks records from begin
to end in steps of 0x70; a begin equal to end skips the loop.

Each record holds three string-vectors, torn down in this fixed
order: the vector at +0x50 (begin +0x50, end +0x58, capacity end
+0x60), then the vector at +0x38 (begin +0x38, end +0x40,
capacity end +0x48), then the vector at +0x08 (begin +0x08,
end +0x10, capacity end +0x18). Each vector walk visits 0x20-byte
elements in order; a string element is disposed under the
short-form rule the routine pins: when the element data pointer
equals the element's own +0x10 slot address, the string is in
short form and nothing is freed; otherwise the sized delete
frees capacity + 1 bytes. After a vector's elements, the
vector's own buffer is freed as one span (capacity end minus
begin) whenever the begin pointer is non-null; a null begin
frees nothing for that vector. Record fields outside the three
vectors (+0x00..+0x08, +0x20..+0x38, +0x68..+0x70) are never
read by the routine and are not modelled.

Exit: the holder's own buffer is freed as one span (holder
capacity end minus holder begin) whenever the holder begin is
non-null, even for an empty vector; a null holder begin returns
plainly. The holder itself is never freed.

Representation: a string element is (short_form, capacity);
a vector is a dict with "elems" (list of elements in walk
order), "begin" (int address or None) and "cap" (int address
or None); a record is a dict with keys "v50", "v38", "v08";
a holder is a dict with "records" (list, in walk order),
"begin" and "cap". ``destroy`` returns the ordered event list:
("free", size) for a heap string, ("free_span", size) for a
vector or holder buffer span. An inconsistent shape (a null
begin paired with elements, or a null holder begin paired with
records) raises ValueError, mirroring that the routine would
walk a range it cannot bound. Holder/record/vector dicts,
record/element lists and element tuples are read exactly (no
subclass, dict-key or generator aliasing), ``short_form`` is an
exact bool, and the whole walk is validated before any event is
appended to a caller-supplied list.
"""

MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a native qword field: exact integers only (bool refused),
    masked to 64 bits, so wide/negative inputs wrap as the register does."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _exact_dict(value, name):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _exact_keys(value, allowed, name):
    if any(type(key) is not str for key in value) or not (
            set(value) <= allowed):
        raise ValueError("%s carries undocumented keys" % name)


def _field(container, key, name):
    if key not in container:
        raise ValueError("%s is missing %r" % (name, key))
    return container[key]


def _exact_list(value, name):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % name)
    return list(value)


def _begin(container, name):
    ptr = _field(container, "begin", name)
    return 0 if ptr is None else _qword("begin", ptr)


def _span(begin, cap):
    return (_qword("cap", cap) - begin) & MASK64


def _snapshot_string_vector(vec, name, seen=None):
    """Validate one vector and return its planned events.

    Nothing is emitted to the caller here, so a malformed later
    vector cannot leave partial frees in the caller's event list.
    A null (or wrapping-to-null) begin keeps ``cap`` unread, and a
    short-form element keeps its capacity unread, as pinned.
    """
    _exact_dict(vec, name)
    _exact_keys(vec, {"elems", "begin", "cap"}, name)
    begin = _begin(vec, name)
    raw_elems = _field(vec, "elems", name)
    elems = _exact_list(raw_elems, name + " elems")
    if not begin:
        if elems:
            raise ValueError("null vector begin with elements")
        return ()
    # Each record slot and vector field is a distinct
    # buffer: one live vector (or one non-empty elements
    # list) spelled in two slots was walked and freed
    # twice. Refuse the alias while planning, before any
    # event reaches the caller; distinct equal vectors
    # and shared empty/null spellings stay legitimate.
    if seen is not None:
        if id(vec) in seen["vectors"] or (
                elems and id(raw_elems) in seen["elems"]):
            raise ValueError(
                "%s aliases another string vector" % name)
        seen["vectors"].add(id(vec))
        if elems:
            seen["elems"].add(id(raw_elems))
    planned = []
    for elem in elems:
        if type(elem) is not tuple or len(elem) != 2:
            raise ValueError(
                "string element must be an exact (short_form, capacity) tuple")
        short_form, capacity = elem
        if type(short_form) is not bool:
            raise ValueError("short_form must be an exact bool")
        if not short_form:
            planned.append(("free", (_qword("capacity", capacity) + 1) & MASK64))
    planned.append(("free_span", _span(begin, _field(vec, "cap", name))))
    return tuple(planned)


def _snapshot_record(rec, seen=None):
    _exact_dict(rec, "record")
    _exact_keys(rec, {"v50", "v38", "v08"}, "record")
    planned = []
    for key in ("v50", "v38", "v08"):
        planned.extend(_snapshot_string_vector(
            _field(rec, key, "record"), key, seen))
    if seen is not None and planned:
        if id(rec) in seen["records"]:
            raise ValueError("record aliases another record slot")
        seen["records"].add(id(rec))
    return planned


def destroy(holder, events=None):
    """Return the ordered free events for destroying ``holder``."""
    if events is None:
        events = []
    elif type(events) is not list:
        raise ValueError("events must be an exact list")
    _exact_dict(holder, "holder")
    _exact_keys(holder, {"records", "begin", "cap"}, "holder")
    begin = _begin(holder, "holder")
    records = _exact_list(_field(holder, "records", "holder"), "records")
    if not begin:
        if records:
            raise ValueError("null holder begin with records")
        return events
    # Validate and plan the whole walk before touching the
    # caller's event list.
    planned = []
    seen = {"records": set(), "vectors": set(), "elems": set()}
    for rec in records:
        planned.extend(_snapshot_record(rec, seen))
    planned.append(("free_span", _span(begin, _field(holder, "cap", "holder"))))
    events.extend(planned)
    return events
