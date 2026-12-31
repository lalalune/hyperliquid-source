"""Model of node #115 routine 0x5d54d10: refresh a holder's string
field from the registry accessor's output.

A string value is a dict:
  {"data": bytes | None, "heap": bool, "capacity": int | None}
where "data" is the string bytes (None, or an exact integer that is
zero at qword width, means a null pointer, only valid for a heap
value; results spell it None), "heap" selects the heap form (buffer owned
elsewhere, capacity meaningful) versus the short form (buffer inline,
at most 15 bytes), and "capacity" is the heap capacity (None for
short form).

assign_produced(dest, produced) reproduces the routine's assignment
tail after the accessor call (records.json, "assignment_rules"):
  - heap produced: move. The destination takes the produced pointer,
    size and capacity; the produced temp is reset to empty short
    form and frees nothing.
  - short produced: copy. The produced bytes are copied into the
    destination's existing buffer; the destination keeps its pointer
    and capacity; the produced temp frees nothing (short form).
  - on the move path only, a previous heap destination buffer with a
    non-null pointer is freed with (old capacity + 1).
Returns (new_dest, frees) where frees is a list of ("old", size)
entries, size being the sized-delete size argument.
refresh_string_field(dest, accessor_output) is the whole routine:
the accessor call (output as input) followed by the assignment.
"""

MAX_SHORT = 15
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    # Exact int only: an int subclass can override __and__ to
    # invent the capacity the move/copy/free sizes are read at.
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _data(value):
    # The data pointer is tested at full width (0x5d54d6f, test
    # %rax,%rax): a zero qword, wide zero included, is null. Any
    # other value is left for _check to accept or refuse.
    data = value["data"]
    if type(data) is int and data & MASK64 == 0:
        return None
    return data


def _check(value, name):
    # Exact dict only: a subclass lying through __getitem__
    # could spell the data/heap/capacity the refresh moves,
    # copies or frees by, for either dest or produced.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    # Exact modelled field set: a missing field crashed with a
    # raw KeyError instead of refusing, and an extra field was
    # silently ignored, so a value carrying a fourth modelled
    # field refreshed as if it were the documented triple.
    if set(value) != {"data", "heap", "capacity"} or any(
            type(key) is not str for key in value):
        raise ValueError(
            "%s must hold exactly data/heap/capacity" % name)
    data, heap, capacity = _data(value), value["heap"], value["capacity"]
    # The documented shapes are exact: heap is a bool selecting the
    # form (a truthy string/1 would silently take the move path)
    # and data is bytes or None (a str/bytearray would be stored
    # as-is, and a bytearray would alias the produced temp on the
    # copy path instead of being copied).
    if type(heap) is not bool:
        raise ValueError("%s: heap must be a bool" % name)
    if data is not None and type(data) is not bytes:
        raise ValueError("%s: data must be bytes or None" % name)
    if heap:
        # Capacity is meaningful for every heap value, null data
        # included: reading it only when data is present let a
        # null-pointer heap dest carry a bool/str/float/subclass
        # capacity through the move path (which frees nothing for
        # a null dest, so nothing downstream read it either), and
        # a None capacity crashed with a raw AssertionError
        # instead of refusing like the other malformed spellings.
        capacity = _qword("capacity", capacity)
        if data is not None and len(data) > capacity:
            # Refuse like every other malformed spelling: a raw
            # AssertionError also vanishes under python -O.
            raise ValueError(f"{name}: size over capacity")
    else:
        # Same refusal as the exact-type guards above: these
        # shape checks were raw asserts, so malformed short
        # values crashed with AssertionError (and passed
        # silently under python -O) instead of refusing.
        if capacity is not None:
            raise ValueError(f"{name}: short value needs no capacity")
        if data is None:
            raise ValueError(f"{name}: short value needs a buffer")
        if len(data) > MAX_SHORT:
            raise ValueError(f"{name}: short value over 15 bytes")


def assign_produced(dest, produced):
    _check(dest, "dest")
    _check(produced, "produced")
    if dest is produced:
        # Self move-assignment is a no-op (as in the sibling
        # record move's self-move guard): the move path freed
        # the destination's old buffer and then handed that
        # same freed buffer back as the new destination.
        return {"data": _data(dest), "heap": dest["heap"],
                "capacity": (_qword("capacity", dest["capacity"])
                             if dest["heap"] else None)}, []
    frees = []
    if produced["heap"]:
        # Move path (routine: destination short-form + heap produced,
        # or destination heap + heap produced).
        if dest["heap"] and _data(dest) is not None:
            frees.append(("old",
                          (_qword("capacity", dest["capacity"]) + 1)
                          & MASK64))
        new_dest = {"data": _data(produced), "heap": True,
                    "capacity": _qword("capacity",
                                       produced["capacity"])}
    else:
        # Copy path (routine: either destination form + short
        # produced). The destination buffer must exist: a null-pointer
        # destination cannot receive a copy, matching the binary,
        # which stores through the destination pointer unconditionally.
        if _data(dest) is None:
            raise ValueError("copy into null-pointer dest")
        capacity = dest["capacity"]
        if dest["heap"]:
            capacity = _qword("capacity", capacity)
            if capacity < len(produced["data"]):
                raise ValueError("copy overflows heap destination")
        new_dest = {"data": produced["data"], "heap": dest["heap"],
                    "capacity": capacity}
    return new_dest, frees


def refresh_string_field(dest, accessor_output):
    """Whole routine: accessor output (input) assigned into dest."""
    return assign_produced(dest, accessor_output)
