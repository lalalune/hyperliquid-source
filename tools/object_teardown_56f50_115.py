"""Python model of node #115 routine 0x5d56f50 (RE-001 object teardown).

The routine takes an object in rdi and tears down its members in a
fixed order, but never frees the object itself, never reads a vtable
slot, and performs no canary check. It pushes r15/r14/r13/r12/rbp/rbx
and reserves 8 bytes of stack.

String rule (everywhere below): a string is (text, heap_capacity or
None); None means short form (data pointer equals the string address
+ 0x10), which frees nothing, otherwise a sized delete of (pointer,
capacity + 1).

Buffer rules: a reset-capable buffer is {"begin": bool,
"end_differs": bool, "size": int} -- when end differs from begin the
end is first reset to begin, then the buffer is freed with its size
when begin is non-null. A free-only buffer is {"begin": bool,
"size": int} -- freed with its size when begin is non-null, with no
end reset.

Phases, in order:
 1. +0x1f0 pointer: if non-null, call 0x5f3c850 with it, then a sized
    delete of 0x10 (call-shape only for the callee).
 2. +0x148 flag: zeroed when nonzero.
 3. +0x198 buffer (reset-capable; capacity end +0x1a8).
 4. Record loop over [+0x130, +0x138) with stride 0x218; per record:
    +0x210 pointer: if non-null, call 0x5d8d820 with it, then a sized
    delete of 0x290; the count at +0x68 walks a string array at +0x1f0
    in reverse (stride 0x30), disposing each string and ending at 0;
    the string vector at +0x1f8/+0x200 is disposed forward (stride
    0x30), its end reset to begin when non-empty, and its buffer freed
    (capacity end +0x208); the +0x00 flag is zeroed when nonzero; the +0x50 buffer
    is reset-capable (capacity end +0x60). The record pointer is
    advanced to the next record before the +0x50 buffer free.
    A second loop over the same +0x1f8 range is present in the code
    but unreachable: its entry test compares the reloaded begin
    against the same begin value, so it always jumps to the buffer
    free; the model emits no operations for it.
 5. Record array: the +0x130 buffer freed (capacity end +0x140).
 6. +0xc8 flag: zeroed when nonzero.
 7. +0x118 buffer (reset-capable; capacity end +0x128).
 8. Call 0x5d35c30 with object+0xb0 (call-shape only).
 9. +0x98 buffer, then +0x80 buffer (free-only).
10. String vector at +0x68/+0x70 (stride 0x28; string at element
    +0x08, short-form address element +0x18), then its buffer freed
    (capacity end +0x78).
11. +0x50 buffer (free-only).
12. Element loop at +0x38/+0x40 (stride 0x40): per element, the
    +0x38 pointer, when non-null, is passed to 0x5d350c0
    (call-shape only), then the +0x08 string is disposed; then the
    buffer is freed (capacity end +0x48).
13. Element loop at +0x08/+0x10 (stride 0x40): per element, the +0x20
    string then the +0x00 string are disposed; then the buffer is
    freed (capacity end +0x18) via a tail jump to the sized-delete
    PLT, or the routine returns plainly when the buffer is null.

The +0x1f0 string array inside each record is not freed by this
routine: its strings are disposed and its count cleared, but no sized
delete of the array buffer appears in the routine.

Records are dicts: {"elem_210": id or None,
"count_strings": [string], "strvec": [string],
"strvec_buf": free-only buffer, "flag_00": bool,
"buf_50": reset-capable buffer}. Objects are dicts with the keys used
by teardown(); teardown returns the operation list.

Shapes are read exactly: the object, each record and each buffer must
be a plain dict carrying every read member under a plain-str key,
flags and buffer begin/end_differs must be plain bools, each string
and element a plain 2-tuple, and each vector a plain list. Malformed
shapes are refused with ValueError before any op is emitted. Slots
the routine never reads stay unread: extra members, a null-begin
buffer's size, a string's text, and pointer/member identities (only
null-ness is read).
"""

from decimal import Decimal
from fractions import Fraction

ENTRY_CALL = 0x5F3C850
ENTRY_SIZE = 0x10
RECORD_CALL = 0x5D8D820
RECORD_ELEM_SIZE = 0x290
MEMBER_CALL = 0x5D35C30
ELEM_CALL = 0x5D350C0
RECORD_STRIDE = 0x218

MASK64 = (1 << 64) - 1

def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _is_null_pointer(value):
    """A pointer qword is null as None, 0, or 2**64 wrapping to 0;
    opaque non-integer tokens stay live. Inexact numeric spellings
    (bool/int-subclass, float, complex, Decimal, Fraction) hash and
    compare equal to the exact qwords they spell, so they are refused
    rather than read as live pointers."""
    if type(value) is bool or (isinstance(value, int)
                               and type(value) is not int) or \
            isinstance(value, (float, complex, Decimal, Fraction)):
        raise ValueError("pointer is not an exact qword spelling")
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


def _members(name, mapping, required):
    """Read the required members of a plain dict under plain-str keys.

    Extra members are never read and stay unread.
    """
    if type(mapping) is not dict:
        raise ValueError("%s is not a plain dict" % name)
    for key in mapping:
        if type(key) is not str and isinstance(key, str) and \
                any(str.__eq__(key, req) for req in required):
            raise ValueError("%s key is not a plain str" % name)
    members = {}
    for key in required:
        if key not in mapping:
            raise ValueError("%s is missing %r" % (name, key))
        members[key] = mapping[key]
    return members


def _bool(name, value):
    if type(value) is not bool:
        raise ValueError("%s is not a plain bool" % name)
    return value


def _string(name, string):
    """Snapshot a string as its sized-delete size, or None if short.

    The text is never read; only the heap capacity is.
    """
    if type(string) is not tuple or len(string) != 2:
        raise ValueError("%s is not a plain 2-tuple" % name)
    heap_cap = string[1]
    if heap_cap is None:
        return None
    return (_qword(name + ".capacity", heap_cap) + 1) & MASK64


def _buffer(name, buf, reset):
    """Snapshot a buffer as (begin, end_differs, masked size or None).

    The size is read only when begin is non-null; a null-begin
    buffer's size stays unread, even when absent.
    """
    required = ("begin", "end_differs") if reset else ("begin",)
    members = _members(name, buf, required)
    begin = _bool(name + ".begin", members["begin"])
    end_differs = (_bool(name + ".end_differs", members["end_differs"])
                   if reset else False)
    size = None
    if begin:
        size = _qword(name + ".size",
                      _members(name, buf, ("size",))["size"])
    return (begin, end_differs, size)


def _vector(name, value):
    if type(value) is not list:
        raise ValueError("%s is not a plain list" % name)
    return list(value)


def _strings(name, value):
    return [_string("%s[%d]" % (name, i), string)
            for i, string in enumerate(_vector(name, value))]


def _pair(name, value):
    if type(value) is not tuple or len(value) != 2:
        raise ValueError("%s is not a plain 2-tuple" % name)
    return value


def _record(name, record):
    members = _members(name, record, (
        "elem_210", "count_strings", "strvec", "strvec_buf",
        "flag_00", "buf_50"))
    return (
        members["elem_210"],
        _strings(name + ".count_strings", members["count_strings"]),
        _strings(name + ".strvec", members["strvec"]),
        _buffer(name + ".strvec_buf", members["strvec_buf"], False),
        _bool(name + ".flag_00", members["flag_00"]),
        _buffer(name + ".buf_50", members["buf_50"], True),
    )


def _dispose_string(owner, sized, ops):
    if sized is None:
        ops.append(("dispose_string", owner, "short"))
    else:
        ops.append(("dispose_string", owner, "sized", sized))


def _reset_buffer(field, buf, ops):
    begin, end_differs, size = buf
    if end_differs:
        ops.append(("reset_end", field))
    if begin:
        ops.append(("free_buffer", field, size))


def _free_buffer(field, buf, ops):
    begin, _end_differs, size = buf
    if begin:
        ops.append(("free_buffer", field, size))


def _teardown_record(record, index, ops):
    elem, count_strings, strvec, strvec_buf, flag_00, buf_50 = record
    if not _is_null_pointer(elem):
        ops.append(("member_call", f"record{index}+0x210", RECORD_CALL))
        ops.append(("free", f"record{index}+0x210", RECORD_ELEM_SIZE))
    for i, sized in enumerate(reversed(count_strings)):
        # The walk is reverse (last element first), so the label
        # must carry the element's own index, not the walk step:
        # enumerate(reversed(...)) labelled the size of element
        # [len-1] as [0].
        _dispose_string(
            f"record{index}+0x1f0[{len(count_strings) - 1 - i}]",
            sized, ops)
    ops.append(("clear_count", f"record{index}+0x68"))
    for i, sized in enumerate(strvec):
        _dispose_string(f"record{index}+0x1f8[{i}]", sized, ops)
    if strvec:
        # An empty vector jumps straight to the buffer free, so the
        # end reset only happens after a non-empty dispose pass.
        ops.append(("reset_end", f"record{index}+0x200"))
    _free_buffer(f"record{index}+0x1f8", strvec_buf, ops)
    if flag_00:
        ops.append(("clear_flag", f"record{index}+0x00"))
    _reset_buffer(f"record{index}+0x50", buf_50, ops)


def teardown(obj):
    """Tear down `obj` per routine 0x5d56f50; return the operation list.

    Every shape is read exactly and validated before the first op is
    emitted, so a malformed member is refused with ValueError and no
    partial op list escapes.
    """
    members = _members("obj", obj, (
        "ptr_1f0", "flag_148", "buf_198", "records", "record_array",
        "flag_c8", "buf_118", "buf_98", "buf_80", "strvec_68",
        "buf_68", "buf_50", "elems_38", "buf_38", "elems_08",
        "buf_08"))
    ptr_1f0 = members["ptr_1f0"]
    flag_148 = _bool("obj.flag_148", members["flag_148"])
    buf_198 = _buffer("obj.buf_198", members["buf_198"], True)
    raw_records = _vector("obj.records", members["records"])
    # Each record is a distinct array element torn down once:
    # the same record dict spelled twice would run its member
    # call, string disposes and buffer frees twice (a double
    # teardown of one element), so refuse duplicate identity
    # before any op is emitted.
    seen_records = set()
    for record in raw_records:
        if id(record) in seen_records:
            raise ValueError(
                "obj.records holds the same record twice")
        seen_records.add(id(record))
    records = [_record("obj.records[%d]" % i, record)
               for i, record in enumerate(raw_records)]
    record_array = _buffer("obj.record_array",
                           members["record_array"], False)
    flag_c8 = _bool("obj.flag_c8", members["flag_c8"])
    buf_118 = _buffer("obj.buf_118", members["buf_118"], True)
    buf_98 = _buffer("obj.buf_98", members["buf_98"], False)
    buf_80 = _buffer("obj.buf_80", members["buf_80"], False)
    strvec_68 = _strings("obj.strvec_68", members["strvec_68"])
    buf_68 = _buffer("obj.buf_68", members["buf_68"], False)
    buf_50 = _buffer("obj.buf_50", members["buf_50"], False)
    elems_38 = []
    for i, elem in enumerate(_vector("obj.elems_38",
                                     members["elems_38"])):
        member, string = _pair("obj.elems_38[%d]" % i, elem)
        elems_38.append((member, _string(
            "obj.elems_38[%d].string" % i, string)))
    buf_38 = _buffer("obj.buf_38", members["buf_38"], False)
    elems_08 = []
    for i, elem in enumerate(_vector("obj.elems_08",
                                     members["elems_08"])):
        string_b, string_a = _pair("obj.elems_08[%d]" % i, elem)
        elems_08.append((
            _string("obj.elems_08[%d].string_b" % i, string_b),
            _string("obj.elems_08[%d].string_a" % i, string_a)))
    buf_08 = _buffer("obj.buf_08", members["buf_08"], False)
    # One buffer dict models one allocation: the same live buffer
    # filed in two slots (e.g. buf_98 and buf_80) emitted
    # free_buffer twice for one allocation. Record identity is
    # already censused above for the same reason; census live
    # buffer identity across every buffer slot before any op.
    # A shared null-begin buffer frees nothing and stays legal.
    seen_buffers = set()
    buffer_slots = [members[key] for key in (
        "buf_198", "record_array", "buf_118", "buf_98", "buf_80",
        "buf_68", "buf_50", "buf_38", "buf_08")]
    for record in raw_records:
        buffer_slots.append(record["strvec_buf"])
        buffer_slots.append(record["buf_50"])
    for buf in buffer_slots:
        if type(buf) is dict and buf.get("begin") is True:
            if id(buf) in seen_buffers:
                raise ValueError(
                    "same live buffer filed in two slots")
            seen_buffers.add(id(buf))

    ops = []
    if not _is_null_pointer(ptr_1f0):
        ops.append(("member_call", "obj+0x1f0", ENTRY_CALL))
        ops.append(("free", "obj+0x1f0", ENTRY_SIZE))
    if flag_148:
        ops.append(("clear_flag", "obj+0x148"))
    _reset_buffer("obj+0x198", buf_198, ops)
    for i, record in enumerate(records):
        _teardown_record(record, i, ops)
    _free_buffer("obj+0x130", record_array, ops)
    if flag_c8:
        ops.append(("clear_flag", "obj+0xc8"))
    _reset_buffer("obj+0x118", buf_118, ops)
    ops.append(("member_call", "obj+0xb0", MEMBER_CALL))
    _free_buffer("obj+0x98", buf_98, ops)
    _free_buffer("obj+0x80", buf_80, ops)
    for i, sized in enumerate(strvec_68):
        _dispose_string(f"obj+0x68[{i}]", sized, ops)
    _free_buffer("obj+0x68", buf_68, ops)
    _free_buffer("obj+0x50", buf_50, ops)
    for i, (member, sized) in enumerate(elems_38):
        if not _is_null_pointer(member):
            ops.append(("member_call", f"obj+0x38[{i}]+0x38", ELEM_CALL))
        _dispose_string(f"obj+0x38[{i}]", sized, ops)
    _free_buffer("obj+0x38", buf_38, ops)
    for i, (sized_b, sized_a) in enumerate(elems_08):
        _dispose_string(f"obj+0x08[{i}]+0x20", sized_b, ops)
        _dispose_string(f"obj+0x08[{i}]+0x00", sized_a, ops)
    if buf_08[0]:
        ops.append(("tail_free_buffer", "obj+0x08", buf_08[2]))
    else:
        ops.append(("plain_return",))
    return ops
