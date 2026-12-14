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
SENTINEL = 0x100000001  # use == 1 and weak == 1 as one 64-bit value


def _exact(value, name, mask):
    """Read a native field at its exact integer width."""
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask

def _exact_map(value, name, fields):
    # Holder/element records are plain dicts with exactly the
    # documented fields: a dict subclass can spell a field it
    # does not hold, an extra/str-subclass key is a field the
    # routine never reads, and a missing field used to fault
    # with KeyError mid-validation.
    if type(value) is not dict or set(value) != set(fields) or any(
            type(key) is not str for key in value):
        raise ValueError("%s is not an exact map: %r" % (name, value))
    return value


def _exact_control(ctrl):
    # Only a plain Control (or None) is a control block: a
    # subclass/duck type can spell use/weak with properties
    # that change between validation and release, and extra
    # slots are state the routine never reads.
    if ctrl is None:
        return None
    if type(ctrl) is not Control:
        raise ValueError("control is not an exact Control: %r" % (ctrl,))
    state = object.__getattribute__(ctrl, "__dict__")
    if type(state) is not dict or set(state) != {
            "use", "weak", "disposed", "destroyed",
            "destroyer_called"} or any(
            type(key) is not str for key in state):
        raise ValueError("control slots are not exact: %r" % (ctrl,))
    _exact(state["use"], "use count", MASK32)
    _exact(state["weak"], "weak count", MASK32)
    return ctrl


def _exact_string(string):
    # A string field is exactly ("short",) or ("heap", cap):
    # any other tag used to fall into the heap arm, and a
    # list/str-subclass spelling aliased the tuple form.
    if type(string) is not tuple or not string or type(string[0]) is not str:
        raise ValueError("string is not an exact form: %r" % (string,))
    if string[0] == "short" and len(string) == 1:
        return string
    if string[0] == "heap" and len(string) == 2:
        _exact(string[1], "capacity", MASK64)
        return string
    raise ValueError("string is not an exact form: %r" % (string,))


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
        return ((_exact(self.weak, "weak count", MASK32) << 32)
                | _exact(self.use, "use count", MASK32))


def release_control(ctrl, single_threaded=True):
    """Release one control block; returns the path taken as op names."""
    if type(single_threaded) is not bool:
        raise ValueError("single_threaded must be an exact bool")
    _exact_control(ctrl)
    if ctrl is None:
        raise ValueError("control is not an exact Control: None")
    ops = []
    # Normalise the halves before any mutation: a malformed
    # (bool) half refuses with the block untouched.
    ctrl.use = _exact(ctrl.use, "use count", MASK32)
    ctrl.weak = _exact(ctrl.weak, "weak count", MASK32)
    if ctrl.combined() == SENTINEL:
        # Zero the whole count, then dispose virtual (+0x10) and
        # destroy virtual (+0x18) directly. The helper is NOT used.
        ctrl.use = 0
        ctrl.weak = 0
        ctrl.disposed = True
        ctrl.destroyed = True
        ops.append("sentinel_dispose_destroy")
        return ops
    old_use = ctrl.use
    ctrl.use = (ctrl.use - 1) & MASK32
    if old_use == 1:
        # Helper 0x5d35070: dispose virtual, weak-count decrement,
        # destroy virtual only when the old weak count was 1. That
        # arm cannot fire from here: (use, weak) == (1, 1) is
        # intercepted by the sentinel path above, so any old weak
        # seen here differs from 1.
        ctrl.destroyer_called = True
        ctrl.disposed = True
        old_weak = ctrl.weak
        ctrl.weak = (ctrl.weak - 1) & MASK32
        ops.append("destroyer_dispose_weakdec")
        if old_weak == 1:  # unreachable from this routine; kept explicit
            ctrl.destroyed = True
            ops.append("destroyer_destroy")
    else:
        ops.append("decrement")
    return ops


def dispose_string(string):
    """string is ("short",) or ("heap", capacity). Returns the op."""
    _exact_string(string)
    if string[0] == "short":
        return "skip_short_string"
    # Heap capacity is a qword; the sized delete is capacity + 1
    # in wrapping 64-bit arithmetic.
    capacity = _exact(string[1], "capacity", MASK64)
    return ("free_string", (capacity + 1) & MASK64)


def release_array(holder, single_threaded=True):
    """holder: {"elements": [{"control": Control|None,
    "string": ("short",)|("heap", cap)}], "buffer": None|size}.
    Returns the ordered op list; mutates the control blocks."""
    if type(single_threaded) is not bool:
        raise ValueError("single_threaded must be an exact bool")
    _exact_map(holder, "holder", ("elements", "buffer"))
    elements = holder["elements"]
    if type(elements) is not list:
        raise ValueError("elements is not an exact list: %r" % (elements,))
    # Snapshot and validate every element shape (exact element
    # map, exact Control/None, exact string form, control
    # halves, heap capacities) before releasing anything, so a
    # malformed element leaves earlier controls untouched.
    snapshot = []
    for element in elements:
        _exact_map(element, "element", ("control", "string"))
        snapshot.append((_exact_control(element["control"]),
                         _exact_string(element["string"])))
    if holder["buffer"] is None:
        if snapshot:
            raise ValueError("null buffer with a non-empty range")
        return ["return_null_buffer"]
    buffer_size = _exact(holder["buffer"], "buffer size", MASK64)
    ops = []
    for index, (ctrl, string) in enumerate(snapshot):
        if ctrl is None:
            ops.append((index, "skip_null_control"))
        else:
            for op in release_control(ctrl, single_threaded):
                ops.append((index, op))
        string_op = dispose_string(string)
        if isinstance(string_op, tuple):
            ops.append((index, string_op[0], string_op[1]))
        else:
            ops.append((index, string_op))
    ops.append(("free_buffer", buffer_size))
    return ops
