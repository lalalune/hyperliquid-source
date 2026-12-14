"""Python model of node #115's group-sum getter 0x5eeb670 and its
callee, the nested group sum 0x5f6abb0.

Implements the semantics pinned by
research/work-items/RE-001-group-sum-getter-115. The getter takes
(outer, out, obj): the outer object in rdi is IGNORED, out is the
rsi pointer (modelled as a one-element list), and the summed object
is the fourth argument in rcx. The getter stores one qword to *out
and returns 1 unconditionally: 0 when the object is null, otherwise
the group sum.

State shapes (all plain dicts, no binary layout):

- A sum object is::

    {
      "addr": int,            # the object's own base address
      "field10": {"addr": int, "field8c0": value},
                              # mirrors [obj + 0x10] and the qword
                              # at [obj + 0x10] + 0x8c0
      "vec_begin": int,       # value at obj + 0x100
      "vec_end": int,         # value at obj + 0x108
      "field70": int,         # value at obj + 0x70
      "inline_descs": [...],  # group descriptors for indices 0..7
      "vec_descs": [...],     # group descriptors for indices 8+
    }

  A group descriptor is ``(count, [items])`` where each item is
  ``{"field28": value}`` mirroring the qword at item + 0x28; the
  binary reads the descriptor's count from [desc] and its item base
  from [desc + 0x08], with item stride 80 bytes.

- The 5-argument callee 0x5f415c0 is NOT read; it is a
  caller-supplied callable receiving, in order, ([field10] + 0x8c0
  value, obj + 0x1040, [field10] + 0x40, item field28, obj + 0x1118),
  and its return is added to the running sum. The binary re-reads
  [obj + 0x10] for every item, so the model re-reads ``field10``
  per item too.

Model-side guards (not binary behavior, stated explicitly): the
binary has no null checks and would fault on a dangling pointer,
and a negative group total would loop rather than return; the
model raises ValueError for a negative total instead of looping.
Descriptor lists shorter than the addressed index raise IndexError
naturally, mirroring an out-of-range read the binary would fault
on. The group total, each descriptor count and the running sum
are read at qword width, wrapping modulo 2**64 as the binary's
sar/add, cmpq/jb and add do.
"""

MASK64 = (1 << 64) - 1


def _exact_qword(value, name):
    if type(value) is not int:
        raise ValueError("%s is not an exact integer: %r" % (name, value))
    return value & MASK64


def _signed64(value):
    value = _exact_qword(value, "value")
    return value - (1 << 64) if value >> 63 else value


def _exact_shape(value, kind, name):
    """Reject containers aliasing a documented plain shape.

    The state shapes above are plain dicts, lists and
    ``(count, [items])`` tuples.  Without this gate a dict
    descriptor array answers indexing like the array, a dict item
    list supplies items by key, a list descriptor unpacks like
    the tuple, and a dict ``out`` accepts the store at key 0 --
    none of which is the documented shape, and all silently.
    """
    if type(value) is not kind:
        raise ValueError("%s must be an exact %s" % (name, kind.__name__))
    return value


def _exact_out(out):
    """Refuse a malformed store target before any callee runs.

    ``out`` is the documented one-element list mirroring the rsi
    pointer.  A dict would silently take the store at key 0, and
    a tuple or empty list would fault only after the callee's
    side effects had already run.
    """
    _exact_shape(out, list, "out")
    if len(out) != 1:
        raise ValueError("out must be a one-element list")
    return out


def group_sum(obj, callee):
    """Group sum 0x5f6abb0: sum of callee returns over all groups.

    total = arithmetic_shift_right(vec_end - vec_begin, 4) + field70.
    A total of 0 returns 0 at once. Group i uses inline_descs[i]
    for i <= 7 and vec_descs[i - 8] for i > 7; a group whose count
    is 0 contributes nothing. Within a group, item j contributes
    callee(field10.field8c0, obj.addr + 0x1040,
    field10.addr + 0x40, item.field28, obj.addr + 0x1118).
    """
    _exact_shape(obj, dict, "sum object")
    total = ((_signed64(_exact_qword(obj["vec_end"], "vec_end")
                         - _exact_qword(obj["vec_begin"],
                                        "vec_begin")) >> 4)
             + _exact_qword(obj["field70"], "field70")) & MASK64
    if total >> 63:
        raise ValueError("negative group total %d" % _signed64(total))
    if total == 0:
        return 0
    result = 0
    for i in range(total):
        # The descriptor arrays are read only for addressed
        # groups: a total of 0 above returns without reading
        # either array, exactly as the binary does.
        if i <= 7:
            descriptor = _exact_shape(obj["inline_descs"], list,
                                      "inline_descs")[i]
        else:
            descriptor = _exact_shape(obj["vec_descs"], list,
                                      "vec_descs")[i - 8]
        if type(descriptor) is not tuple or len(descriptor) != 2:
            raise ValueError("group descriptor is not an exact "
                             "(count, items) tuple: %r" % (descriptor,))
        count, items = descriptor
        count = _exact_qword(count, "descriptor count")
        if count:
            # A zero-count group reads no item base, so the item
            # list shape is checked only for a group that walks.
            _exact_shape(items, list, "descriptor items")
        for j in range(count):
            field10 = _exact_shape(obj["field10"], dict, "field10")
            item = _exact_shape(items[j], dict, "group item")
            # The address arguments are lea results in qword
            # registers, so they wrap modulo 2**64 like the total,
            # the descriptor count and the running sum already do.
            result = (result + _exact_qword(callee(
                field10["field8c0"],
                (_exact_qword(obj["addr"], "addr") + 0x1040) & MASK64,
                (_exact_qword(field10["addr"], "field10 addr")
                 + 0x40) & MASK64,
                item["field28"],
                (_exact_qword(obj["addr"], "addr") + 0x1118) & MASK64,
            ), "callee result")) & MASK64
    return result


def getter(outer, out, obj, callee):
    """Getter 0x5eeb670: *out = 0 if obj is null else group_sum(obj).

    The outer argument is ignored entirely. Returns 1 always.
    """
    # The store target is validated before the sum runs: the
    # binary computes into a register and stores once, so a
    # malformed out cell must be refused before the callee's
    # side effects, not after them.
    _exact_out(out)
    if obj is None or (type(obj) is int
                       and obj & MASK64 == 0):
        out[0] = 0
    elif type(obj) is dict:
        out[0] = group_sum(obj, callee)
    else:
        # A nonzero integer, bool, float or other spelling is
        # neither the null pointer nor the documented sum
        # object; refuse it instead of faulting on a subscript
        # after the store target was accepted.
        raise ValueError("sum object is not an exact dict: %r" % (obj,))
    return 1
