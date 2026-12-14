"""Python model of node #115's element-reset function 0x5f54ee0.

Implements the semantics pinned by
research/work-items/RE-001-element-reset-115: a whole-function
reset/clear, not a lone-window fragment. The function zeroes head
scalars, disposes three arrays and one linked list, resets the list
header, and finishes with tail-scalar stores. The recursive callee
0x5f53f50 is by contract only (its internals were not read): the
model calls the supplied ``node_callback`` once per list node with
that node's callee argument, in walk order, and records the
operator-delete of the node itself. The PLT operator delete is also
by contract: a heap buffer is recorded as deleted, a null buffer is
a no-op, and an embedded (SSO) buffer is never deleted.

An object is a dict:

- "dword_0x00": int, "buf_0x08": bytearray or None, "qword_0x10": int
- "field_0x20": int, untouched by the function, carried through
- "buf_0x28": bytearray or None, "qword_0x30": int
- "block_0x48": bytearray of length 0x38, covering + 0x48..+ 0x7f;
  bytes at indices 0x1c..0x1f (+ 0x64..+ 0x67) are NOT written
- "array_0x80": {"elements": [...], "live": int}; each element holds
  one string field {"ptr": ..., "other": int} under "field", where
  "ptr" is EMBEDDED for an SSO buffer, None for no buffer, or a
  token for a heap buffer; "other" is the qword the binary adds 1
  to for the delete size argument
- "list_0xa8": {"head": node or None, "field_0xb0": ..., "field_0xb8":
  ..., "field_0xc0": ...}; a node is {"id": token, "next": node or
  None, "callee_arg": value}
- "array_0xc8": {"elements": [...], "live": int}; each element holds
  four string fields under "f_0x100", "f_0xe0", "f_0x50", "f_0x30",
  disposed in exactly that order
- "array_0xe0": {"elements": [...], "live": int}; each element holds
  two string fields under "f_0x38", "f_0x18", disposed in that order
- "field_0xf8", "field_0x100", "field_0x110", "field_0x118": ints
- "field_0x128", "field_0x130", "field_0x134", "field_0x140": ints;
  "buf_0x138": bytearray or None
- "field_0x158", "field_0x15c", "field_0x168": ints;
  "buf_0x160": bytearray or None

Arrays keep their element lists after the reset (the binary frees
no backing store); only "live" drops to 0, matching the binary's
end := begin store. Returns {"deletes": [(target, size), ...],
"node_calls": [callee_arg, ...]} in execution order.
"""

MASK64 = (1 << 64) - 1


def _qword(name, value):
    # Only an exact int is a qword spelling: bool, float and int
    # subclasses (whose __and__/__eq__ could alias the field)
    # refuse, while wide exact ints still wrap to qword width.
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def _exact_dict(name, value):
    # A dict subclass may answer a second read differently from
    # the validated first read; only an exact dict is the shape
    # the reset validates and then stores into.
    if type(value) is not dict:
        raise ValueError("%s is not an exact dict: %r" % (name, value))
    return value


def _field(mapping, key, what):
    try:
        return mapping[key]
    except KeyError:
        raise ValueError("%s is missing field %r" % (what, key)) from None


# Every top-level field the documented object shape carries.
# Values the reset only overwrites (or carries through untouched,
# like field_0x20) stay unread; only their presence is shape.
_OBJECT_KEYS = (
    "dword_0x00", "buf_0x08", "qword_0x10", "field_0x20",
    "buf_0x28", "qword_0x30", "block_0x48", "array_0x80",
    "list_0xa8", "array_0xc8", "array_0xe0", "field_0xf8",
    "field_0x100", "field_0x110", "field_0x118", "field_0x128",
    "field_0x130", "field_0x134", "buf_0x138", "field_0x140",
    "field_0x158", "field_0x15c", "buf_0x160", "field_0x168",
)


class _Embedded:
    pass


EMBEDDED = _Embedded()


def string_field(ptr, other):
    """One string-like field: ptr is EMBEDDED, None, or a token."""
    return {"ptr": ptr, "other": other}


def _check_field(field, what):
    """Validate one live string field's shape; return its ptr.

    The capacity qword is read only on the heap arm, exactly as
    _dispose reads it, so embedded/null capacities stay unread.
    """
    _exact_dict(what, field)
    ptr = _field(field, "ptr", what)
    if ptr is not EMBEDDED and ptr is not None:
        _qword("other", _field(field, "other", what))
    return ptr


def _dispose(field, deletes):
    """The binary's dispose: skip SSO buffers, delete heap buffers.

    The capacity qword (``other``) is read only on the heap arm;
    embedded/null fields leave it unread.
    """
    ptr = field["ptr"]
    if ptr is EMBEDDED or ptr is None:
        return
    deletes.append((ptr, (_qword("other", field["other"]) + 1) & MASK64))


def _live(array, keys, what):
    """Validate one array's live count and its heap capacities.

    The array is an exact dict holding an exact elements list;
    only live elements are read, so elements past the live count
    keep whatever shape they had, unread.
    """
    _exact_dict(what, array)
    elements = _field(array, "elements", what)
    if type(elements) is not list:
        raise ValueError("%s elements is not an exact list: %r"
                         % (what, elements))
    live = _qword(what + " live", _field(array, "live", what))
    if live > len(elements):
        raise ValueError("%s live count past the modelled elements" % what)
    for element in elements[:live]:
        _exact_dict(what + " element", element)
        for key in keys:
            field = _field(element, key if key else "field",
                           what + " element")
            _check_field(field, what + " field")
    return live


def _check_buffer(buf, what):
    """A cleared buffer is a nonempty exact bytearray.

    Bytes, str and list spellings used to pass the truthiness
    guard and then fault (or alias) at the byte store, after
    earlier stores had already landed.
    """
    if type(buf) is not bytearray or not buf:
        raise ValueError("null/empty buffer at %s would fault" % what)
    return buf


def _clear_buffer(buf, what):
    _check_buffer(buf, what)
    buf[0] = 0


def element_reset(obj, node_callback):
    """The 0x5f54ee0 window. Returns the delete/node-call log."""
    # Validate every field the reset will read before the first
    # store/delete/callback, so a malformed live count, heap
    # capacity, tail qword or buffer leaves the object untouched.
    # Elements past the live count and embedded/null capacities
    # stay unread.
    _exact_dict("object", obj)
    for key in _OBJECT_KEYS:
        _field(obj, key, "object")
    live80 = _live(obj["array_0x80"], (None,), "array_0x80")
    livec8 = _live(obj["array_0xc8"],
                   ("f_0x100", "f_0xe0", "f_0x50", "f_0x30"), "array_0xc8")
    livee0 = _live(obj["array_0xe0"], ("f_0x38", "f_0x18"), "array_0xe0")
    tail100 = _qword("field_0xf8", obj["field_0xf8"])
    tail118 = _qword("field_0x110", obj["field_0x110"])
    for buf_key in ("buf_0x08", "buf_0x28", "buf_0x138", "buf_0x160"):
        _check_buffer(obj[buf_key], buf_key)
    block = obj["block_0x48"]
    if type(block) is not bytearray or len(block) != 0x38:
        # The block covers +0x48..+0x7f exactly; a longer buffer
        # used to be zeroed past the block, and an immutable
        # spelling faulted at the first block store.
        raise ValueError("block_0x48 is not exactly 0x38 exact bytes")
    header = _exact_dict("list_0xa8", obj["list_0xa8"])
    for key in ("head", "field_0xb0", "field_0xb8", "field_0xc0"):
        _field(header, key, "list_0xa8")
    seen = set()
    node = header["head"]
    while node is not None:
        _exact_dict("list node", node)
        for key in ("id", "next", "callee_arg"):
            _field(node, key, "list node")
        if id(node) in seen:
            raise ValueError("cyclic list")
        seen.add(id(node))
        node = node["next"]
    if header["head"] is not None and not callable(node_callback):
        # The callback runs per node, after the head stores and
        # the first array's disposes; a non-callable used to
        # fault there, halfway through the reset. With an empty
        # list the callback is never read.
        raise ValueError("node_callback is not callable")
    deletes = []
    node_calls = []

    # Head scalars: dword at + 0x00, qword at + 0x10, first byte of
    # the buffer at + 0x08; then the buffer at + 0x28 and the qword
    # at + 0x30. Field + 0x20 is never written.
    obj["dword_0x00"] = 0
    obj["qword_0x10"] = 0
    _clear_buffer(obj["buf_0x08"], "+0x08")
    obj["qword_0x30"] = 0
    _clear_buffer(obj["buf_0x28"], "+0x28")

    # Block + 0x48..+ 0x7f: everything zeroed except + 0x64..+ 0x67.
    block = obj["block_0x48"]
    for index in range(0x38):
        if 0x1C <= index <= 0x1F:
            continue
        block[index] = 0

    # First array (+ 0x80, stride 0x28): one dispose per live element.
    first = obj["array_0x80"]
    for element in first["elements"][:live80]:
        _dispose(element["field"], deletes)
    first["live"] = 0

    # Linked list (+ 0xa8): per node, the 0x5f53f50 call by contract
    # with the field at + 0x18, then delete of the 0x30-byte node;
    # then the header reset.
    lst = obj["list_0xa8"]
    node = lst["head"]
    while node is not None:
        node_calls.append(node["callee_arg"])
        node_callback(node["callee_arg"])
        deletes.append((node["id"], 0x30))
        node = node["next"]
    lst["head"] = None
    lst["field_0xb0"] = "embedded_0xa0"
    lst["field_0xb8"] = "embedded_0xa0"
    lst["field_0xc0"] = 0

    # Second array (+ 0xc8, stride 0x130): four disposes per element.
    second = obj["array_0xc8"]
    for element in second["elements"][:livec8]:
        for key in ("f_0x100", "f_0xe0", "f_0x50", "f_0x30"):
            _dispose(element[key], deletes)
    second["live"] = 0

    # Third array (+ 0xe0, stride 0x58): two disposes per element.
    third = obj["array_0xe0"]
    for element in third["elements"][:livee0]:
        for key in ("f_0x38", "f_0x18"):
            _dispose(element[key], deletes)
    third["live"] = 0

    # Tail scalars: conditional stores, then the zero stores and
    # the two buffer-byte stores.
    obj["field_0x100"] = tail100
    obj["field_0x118"] = tail118
    obj["field_0x128"] = 0
    obj["field_0x130"] = 0
    obj["field_0x134"] = 0
    obj["field_0x140"] = 0
    _clear_buffer(obj["buf_0x138"], "+0x138")
    obj["field_0x158"] = 0
    obj["field_0x15c"] = 0
    obj["field_0x168"] = 0
    _clear_buffer(obj["buf_0x160"], "+0x160")

    return {"deletes": deletes, "node_calls": node_calls}
