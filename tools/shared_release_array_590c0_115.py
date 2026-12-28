#!/usr/bin/env python3
"""Model of node #115 routine 0x5d590c0 (FDE 0x5d590c0..0x5d591c1).

Shared-release array teardown: for each 0x40-byte element in the holder
range [holder+0x00, holder+0x08), release the shared control block at
element+0x38 with libstdc++ _Sp_counted_base release semantics, then
dispose the string at element+0x08 with the short-form rule; finally
free the holder buffer (begin, [holder+0x10] - begin) via a tail jump
to the sized-delete PLT, or return plainly when the buffer is null.

The single_threaded flag selects the decrement shape only (plain
decrement when the __libc_single_threaded byte is nonzero, LOCK XADD
otherwise); observable results are identical in both modes.

Preconditions (matching the binary's assumptions): the element range
is valid, or the buffer is null with an empty range. A null buffer
with a non-empty range is not modelled (the binary would dereference
the null begin).
"""

MASK32 = 0xFFFFFFFF
MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # 0x5d59143: test %rbx,%rbx; je 0x5d591b8 skips null control qwords.
    return value is None or (type(value) is int and (value & MASK64) == 0)
SENTINEL = 0x100000001  # use == 1 and weak == 1 as one 64-bit value


def _exact(value, name, mask):
    """Read a native field at its exact integer width."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask



def _field(obj, name):
    # Only an exact str key in the instance dict is the stored
    # field: attribute lookup also finds a str-subclass key
    # hash/eq-matching the field name (and a class attribute
    # spelling a deleted slot), so the model read a value nobody
    # stored under the documented name. A respelled or deleted
    # field refuses like every other malformed spelling; fields
    # on arms that never read them stay unread.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("missing field %r" % (name,))


class Control:
    """A shared control block: low 32 bits use count, high 32 weak."""

    def __init__(self, use, weak):
        self.use = _exact(use, "use count", MASK32)
        self.weak = _exact(weak, "weak count", MASK32)
        self.disposed = False
        self.destroyed = False
        self.destroyer_called = False  # helper 0x5d35070 ran

    def combined(self):
        # Read both halves at dword width at the read site, so a
        # count stored after construction wraps like the native
        # packed qword at control+0x08.
        return ((_exact(_field(self, "weak"), "weak count", MASK32) << 32)
                | _exact(_field(self, "use"), "use count", MASK32))


def release_control(ctrl, single_threaded=True):
    """Release one control block; returns the path taken as op names."""
    # Exact Control only: a subclass lying through properties
    # could spell the use/weak counts or swallow the decrement
    # and disposed/destroyed stores the release reports.
    if type(ctrl) is not Control:
        raise ValueError("control must be an exact Control")
    ops = []
    # Normalise the halves before any mutation: a malformed
    # (bool) half refuses with the block untouched.
    ctrl.use = _exact(_field(ctrl, "use"), "use count", MASK32)
    ctrl.weak = _exact(_field(ctrl, "weak"), "weak count", MASK32)
    if ctrl.combined() == SENTINEL:
        # Zero the whole count, then dispose virtual (+0x10) and
        # destroy virtual (+0x18) directly. The helper is NOT used.
        ctrl.use = 0
        ctrl.weak = 0
        ctrl.disposed = True
        ctrl.destroyed = True
        ops.append("sentinel_dispose_destroy")
        return ops
    old_use = _field(ctrl, "use")
    ctrl.use = (_field(ctrl, "use") - 1) & MASK32
    if old_use == 1:
        # Helper 0x5d35070: dispose virtual, weak-count decrement,
        # destroy virtual only when the old weak count was 1. That
        # arm cannot fire from here: (use, weak) == (1, 1) is
        # intercepted by the sentinel path above, so any old weak
        # seen here differs from 1.
        ctrl.destroyer_called = True
        ctrl.disposed = True
        old_weak = _field(ctrl, "weak")
        ctrl.weak = (_field(ctrl, "weak") - 1) & MASK32
        ops.append("destroyer_dispose_weakdec")
        if old_weak == 1:  # unreachable from this routine; kept explicit
            ctrl.destroyed = True
            ops.append("destroyer_destroy")
    else:
        ops.append("decrement")
    return ops


def dispose_string(string):
    """string is ("short",) or ("heap", capacity). Returns the op."""
    # Exact tuple only: a subclass (or list/dict alias) lying
    # through __getitem__ could spell a short string over a heap
    # one, skipping its sized delete, or invent the capacity.
    if type(string) is not tuple or not string \
            or type(string[0]) is not str:
        raise ValueError("string field is not a pair: %r" % (string,))
    if string[0] == "short":
        if len(string) != 1:
            raise ValueError("string field is not a pair: %r" % (string,))
        return "skip_short_string"
    if string[0] != "heap" or len(string) != 2:
        raise ValueError("unknown string field kind %r" % (string[0],))
    # Heap capacity is a qword; the sized delete is capacity + 1
    # in wrapping 64-bit arithmetic.
    capacity = _exact(string[1], "capacity", MASK64)
    return ("free_string", (capacity + 1) & MASK64)


def release_array(holder, single_threaded=True):
    """holder: {"elements": [{"control": Control|None,
    "string": ("short",)|("heap", cap)}], "buffer": None|size}.
    Returns the ordered op list; mutates the control blocks."""
    # Exact holder/elements only: a dict subclass lying through
    # __getitem__ could spell the elements/buffer the holder
    # does not hold (or flip the buffer on reload), and a list
    # subclass could spell elements that are not in the range.
    if type(holder) is not dict:
        raise ValueError("holder must be an exact dict")
    # Exact holder/elements only: a dict subclass lying through
    # __getitem__ could spell the elements/buffer the holder
    # does not hold (or flip the buffer on reload), and a list
    # subclass could spell elements that are not in the range.
    if type(holder) is not dict:
        raise ValueError("holder must be an exact dict")
    # Documented shape only: an undocumented extra key hides
    # beside the pinned {elements, buffer} holder, even on
    # the null-buffer arm below.
    if any(type(key) is not str or key not in
           {"elements", "buffer"} for key in holder):
        raise ValueError("holder carries undocumented keys")
    elements = holder["elements"]
    if type(elements) is not list:
        raise ValueError("elements must be an exact list")
    if holder["buffer"] is None:
        if elements:
            raise ValueError("null buffer with a non-empty range")
        return ["return_null_buffer"]
    # Validate every field that can refuse (buffer size qword,
    # control halves, heap capacities) before releasing anything,
    # so a malformed element leaves earlier controls untouched.
    buffer_size = _exact(holder["buffer"], "buffer size", MASK64)
    for element in elements:
        # Exact element/Control/string shapes, all checked in
        # this pre-validation pass so a lying later element
        # cannot leave earlier controls already released.
        if type(element) is not dict:
            raise ValueError("element must be an exact dict")
        # Exact element/Control/string shapes, all checked in
        # this pre-validation pass so a lying later element
        # cannot leave earlier controls already released.
        if type(element) is not dict:
            raise ValueError("element must be an exact dict")
        if any(type(key) is not str or key not in
               {"control", "string"} for key in element):
            raise ValueError("element carries undocumented keys")
        ctrl = element["control"]
        if not _is_null_qword(ctrl):
            if type(ctrl) is not Control:
                raise ValueError("control must be an exact Control")
            _exact(_field(ctrl, "use"), "use count", MASK32)
            _exact(_field(ctrl, "weak"), "weak count", MASK32)
        string = element["string"]
        if type(string) is not tuple or not string \
                or type(string[0]) is not str \
                or (string[0] == "short" and len(string) != 1) \
                or (string[0] == "heap" and len(string) != 2) \
                or string[0] not in ("short", "heap"):
            raise ValueError("string field is not a pair: %r" % (string,))
        if string[0] != "short":
            _exact(string[1], "capacity", MASK64)
    ops = []
    for index, element in enumerate(elements):
        ctrl = element["control"]
        if _is_null_qword(ctrl):
            ops.append((index, "skip_null_control"))
        else:
            for op in release_control(ctrl, single_threaded):
                ops.append((index, op))
        string_op = dispose_string(element["string"])
        if isinstance(string_op, tuple):
            ops.append((index, string_op[0], string_op[1]))
        else:
            ops.append((index, string_op))
    ops.append(("free_buffer", buffer_size))
    return ops
