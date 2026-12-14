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
    if type(value) is not kind:
        raise ValueError("%s must be an exact %s" % (name, kind.__name__))
    return value


def _field(mapping, name):
    _exact_shape(mapping, dict, "mapping")
    for key in mapping:
        if key == name and type(key) is not str:
            raise ValueError("%s key must be an exact string" % name)
    return mapping[name]


def group_sum(obj, callee):
    """Group sum 0x5f6abb0: sum of callee returns over all groups.

    total = arithmetic_shift_right(vec_end - vec_begin, 4) + field70.
    A total of 0 returns 0 at once. Group i uses inline_descs[i]
    for i <= 7 and vec_descs[i - 8] for i > 7; a group whose count
    is 0 contributes nothing. Within a group, item j contributes
    callee(field10.field8c0, obj.addr + 0x1040,
    field10.addr + 0x40, item.field28, obj.addr + 0x1118).
    """
    _exact_shape(obj, dict, "object")
    total = ((_signed64(_exact_qword(_field(obj, "vec_end"), "vec_end")
                         - _exact_qword(_field(obj, "vec_begin"),
                                        "vec_begin")) >> 4)
             + _exact_qword(_field(obj, "field70"), "field70")) & MASK64
    if total >> 63:
        raise ValueError("negative group total %d" % _signed64(total))
    if total == 0:
        return 0
    inline = _exact_shape(_field(obj, "inline_descs"), list,
                          "inline_descs")
    vec = _exact_shape(_field(obj, "vec_descs"), list, "vec_descs") \
        if total > 8 else []
    groups = []
    for i in range(total):
        descs = inline if i <= 7 else vec
        index = i if i <= 7 else i - 8
        if index >= len(descs):
            raise ValueError("fewer descriptors than group total")
        desc = descs[index]
        if type(desc) not in (list, tuple) or len(desc) != 2:
            raise ValueError("descriptor must be an exact pair")
        count = _exact_qword(desc[0], "descriptor count")
        items = _exact_shape(desc[1], list, "descriptor items")
        if count > len(items):
            raise ValueError("descriptor count exceeds its items")
        values = [_field(item, "field28") for item in items[:count]]
        groups.append(values)
    result = 0
    if any(groups):
        if not callable(callee):
            raise ValueError("callee must be callable")
        field10 = _exact_shape(_field(obj, "field10"), dict, "field10")
        field8c0 = _field(field10, "field8c0")
        addr = _exact_qword(_field(obj, "addr"), "addr")
        field10_addr = _exact_qword(_field(field10, "addr"),
                                    "field10 addr")
        for values in groups:
            for value in values:
                result = (result + _exact_qword(callee(
                    field8c0,
                    (addr + 0x1040) & MASK64,
                    (field10_addr + 0x40) & MASK64,
                    value,
                    (addr + 0x1118) & MASK64,
                ), "callee result")) & MASK64
    return result


def getter(outer, out, obj, callee):
    """Getter 0x5eeb670: *out = 0 if obj is null else group_sum(obj).

    The outer argument is ignored entirely. Returns 1 always.
    """
    _exact_shape(out, list, "out")
    if len(out) != 1:
        raise ValueError("out must be a one-element list")
    if obj is None or (type(obj) is int and obj & MASK64 == 0):
        out[0] = 0
    elif type(obj) is not dict:
        raise ValueError("object must be an exact dict or a null spelling")
    else:
        out[0] = group_sum(obj, callee)
    return 1
