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

    ``out`` is the documented one-element list mirroring the rsi
    store pointer.  Without this gate a dict ``out`` silently takes
    the store at key 0 and the getter still returns 1, exactly the
    aliasing the sibling getters at 0x5eeb610 and 0x5eeb650 refuse.
    """
    if type(value) is not kind:
        raise ValueError("%s must be an exact %s" % (name, kind.__name__))
    return value


def _field(record, name):
    # A str-subclass key hash/eq-matches the documented field name, so
    # plain subscript would read vec_*/field70/descs/addr/field10/
    # field8c0/field28 from a key that is not the field name. Only an
    # exact str key spells the field; a missing one keeps KeyError,
    # and fields on unread arms stay unread.
    if not any(type(key) is str and key == name for key in record):
        raise KeyError(name)
    return record[name]


def _exact_keys(value, name, allowed):
    # Documented plain-dict shape only: an undocumented extra key
    # (or a non-str key aliasing one) hides beside the shape the
    # packet pins, so the record read is not the documented one.
    # A str-subclass spelling of a documented field is refused by
    # _field when that field is read; missing keys likewise.
    if any(not isinstance(key, str) or key not in allowed
           for key in value):
        raise ValueError("%s carries undocumented keys" % name)
    return value


def group_sum(obj, callee):
    """Group sum 0x5f6abb0: sum of callee returns over all groups.

    total = arithmetic_shift_right(vec_end - vec_begin, 4) + field70.
    A total of 0 returns 0 at once. Group i uses inline_descs[i]
    for i <= 7 and vec_descs[i - 8] for i > 7; a group whose count
    is 0 contributes nothing. Within a group, item j contributes
    callee(field10.field8c0, obj.addr + 0x1040,
    field10.addr + 0x40, item.field28, obj.addr + 0x1118).
    """
    # The summed object is the documented plain dict: a non-dict
    # (a float or bool null spelling included) crashes on the
    # reads below with a raw TypeError, and a dict subclass could
    # spell a different field than the one stored.
    _exact_keys(_exact_shape(obj, dict, "sum object"), "sum object",
                {"addr", "field10", "vec_begin", "vec_end",
                 "field70", "inline_descs", "vec_descs"})
    # The vec holds whole 16-byte descriptors (count at [desc],
    # item base at [desc + 0x08]), so its span is a multiple of
    # 16: an 8-byte span sar-floored to zero descriptors and a
    # 24-byte span invented a second group that crashed after
    # the callee had run. Refuse spans no descriptor vec can
    # spell; negative multiples keep the pinned sar behavior.
    span = _signed64(_exact_qword(_field(obj, "vec_end"), "vec_end")
                     - _exact_qword(_field(obj, "vec_begin"),
                                    "vec_begin"))
    if span % 16:
        raise ValueError("vec span is not a whole number of "
                         "16-byte descriptors")
    total = ((span >> 4)
             + _exact_qword(_field(obj, "field70"), "field70")) & MASK64
    if total >> 63:
        raise ValueError("negative group total %d" % _signed64(total))
    if total == 0:
        return 0
    # The total addresses inline_descs[0..7] then vec_descs[8:]:
    # a total past the supplied descriptors ran the callee for
    # every supplied group and only then crashed raw with
    # IndexError, so a malformed object produced partial
    # callee side effects before failing. Refuse a total the
    # descriptor lists cannot spell before any callee call,
    # reading only the list(s) the total actually addresses.
    inline = _exact_shape(_field(obj, "inline_descs"), list,
                          "inline_descs")
    if total <= 8:
        if total > len(inline):
            raise ValueError(
                "group total names more inline descriptors "
                "than supplied")
    else:
        vec = _exact_shape(_field(obj, "vec_descs"), list,
                           "vec_descs")
        if len(inline) < 8 or total - 8 > len(vec):
            raise ValueError(
                "group total names more descriptors than supplied")
    result = 0
    for i in range(total):
        # Only the addressed descriptor list is read: a dict there
        # silently aliases the list by key, a list descriptor
        # aliases the documented (count, [items]) tuple, a dict
        # items aliases the item list by index, and a string items
        # or list item crashes on the field28 read with a raw
        # TypeError. The field10 object is likewise the documented
        # plain dict.
        if i <= 7:
            descs = _exact_shape(_field(obj, "inline_descs"), list,
                                 "inline_descs")
            desc = descs[i]
        else:
            descs = _exact_shape(_field(obj, "vec_descs"), list, "vec_descs")
            desc = descs[i - 8]
        _exact_shape(desc, tuple, "group descriptor")
        count, items = desc
        count = _exact_qword(count, "descriptor count")
        if count:
            # A zero-count group never reads its items or calls
            # the callee, so both stay unchecked on that arm.
            _exact_shape(items, list, "descriptor items")
            # The descriptor's item array holds exactly count
            # 80-byte items: a count past the supplied items
            # ran the callee for the prefix and then crashed
            # raw. Refuse before this group's callee calls.
            if count > len(items):
                raise ValueError(
                    "descriptor count names more items than supplied")
            if not callable(callee):
                raise ValueError("callee is not callable")
        for j in range(count):
            field10 = _exact_keys(
                _exact_shape(_field(obj, "field10"), dict, "field10"),
                "field10", {"addr", "field8c0"})
            _exact_keys(_exact_shape(items[j], dict, "group item"),
                        "group item", {"field28"})
            # The address arguments are lea results in qword
            # registers, so they wrap modulo 2**64 like the total,
            # the descriptor count and the running sum already do.
            result = (result + _exact_qword(callee(
                _field(field10, "field8c0"),
                (_exact_qword(_field(obj, "addr"), "addr") + 0x1040) & MASK64,
                (_exact_qword(_field(field10, "addr"), "field10 addr")
                 + 0x40) & MASK64,
                _field(items[j], "field28"),
                (_exact_qword(_field(obj, "addr"), "addr") + 0x1118) & MASK64,
            ), "callee result")) & MASK64
    return result


def getter(outer, out, obj, callee):
    """Getter 0x5eeb670: *out = 0 if obj is null else group_sum(obj).

    The outer argument is ignored entirely. Returns 1 always.
    """
    # Validate the store target before anything else: ``out`` is
    # the documented one-element list, not any object accepting
    # [0] = x (a dict would silently take the store at key 0, and
    # an empty list would only fail after the callee had run).
    _exact_shape(out, list, "out")
    if len(out) != 1:
        raise ValueError("out must be a one-element list")
    if obj is None or (type(obj) is int
                       and obj & MASK64 == 0):
        out[0] = 0
    else:
        out[0] = group_sum(obj, callee)
    return 1
