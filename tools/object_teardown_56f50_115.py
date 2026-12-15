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

ENTRY_CALL = 0x5F3C850
ENTRY_SIZE = 0x10
RECORD_CALL = 0x5D8D820
RECORD_ELEM_SIZE = 0x290
MEMBER_CALL = 0x5D35C30
ELEM_CALL = 0x5D350C0
RECORD_STRIDE = 0x218

MASK64 = (1 << 64) - 1

def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 63) <= value <= (1 << 64):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition



def _exact_tables():
    _exact_int(ELEM_CALL, "elem call", 1 << 64, -(1 << 63))
    _exact_int(ENTRY_CALL, "entry call", 1 << 64, -(1 << 63))
    _exact_int(ENTRY_SIZE, "entry size", 1 << 64, -(1 << 63))
    _exact_int(MASK64, "mask64", 1 << 64, -(1 << 63))
    _exact_int(MEMBER_CALL, "member call", 1 << 64, -(1 << 63))
    _exact_int(RECORD_CALL, "record call", 1 << 64, -(1 << 63))
    _exact_int(RECORD_ELEM_SIZE, "record elem size", 1 << 64, -(1 << 63))
    _exact_int(RECORD_STRIDE, "record stride", 1 << 64, -(1 << 63))

def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    _exact_str(name, "name")
    _exact_int(value, "value", 1 << 128, -(1 << 128))
    _exact_tables()
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def _members(name, mapping, required):
    """Read the required members of a plain dict under plain-str keys.

    Extra members are never read and stay unread.
    """
    _exact_str(name, "name")
    _exact_tuple(required, "required")
    for _key in required:
        _exact_str(_key, "required key")
    _exact_tables()
    if type(mapping) is not dict:
        raise ValueError("%s is not a plain dict: %r" % (name, mapping))
    for key in mapping:
        if type(key) is not str and isinstance(key, str) and \
                any(str.__eq__(key, req) for req in required):
            raise ValueError(
                "%s key is not a plain str: %r" % (name, key))
    members = {}
    for key in required:
        if key not in mapping:
            raise ValueError("%s is missing %r" % (name, key))
        members[key] = mapping[key]
    return members


def _bool(name, value):
    _exact_str(name, "name")
    _exact_tables()
    if type(value) is not bool:
        raise ValueError("%s is not a plain bool: %r" % (name, value))
    return value


def _string(name, string):
    """Snapshot a string as its sized-delete size, or None if short.

    The text is never read; only the heap capacity is.
    """
    _exact_str(name, "name")
    _exact_tables()
    if type(string) is not tuple or len(string) != 2:
        raise ValueError("%s is not a plain 2-tuple: %r" % (name, string))
    heap_cap = string[1]
    if heap_cap is None:
        return None
    return (_qword(name + ".capacity", heap_cap) + 1) & MASK64


def _buffer(name, buf, reset):
    """Snapshot a buffer as (begin, end_differs, masked size or None).

    The size is read only when begin is non-null; a null-begin
    buffer's size stays unread, even when absent.
    """
    _exact_str(name, "name")
    _exact_bool(reset, "reset")
    _exact_tables()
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
    _exact_str(name, "name")
    _exact_tables()
    if type(value) is not list:
        raise ValueError("%s is not a plain list: %r" % (name, value))
    return list(value)


def _strings(name, value):
    _exact_str(name, "name")
    _exact_tables()
    return [_string("%s[%d]" % (name, i), string)
            for i, string in enumerate(_vector(name, value))]


def _pair(name, value):
    _exact_str(name, "name")
    _exact_tables()
    if type(value) is not tuple or len(value) != 2:
        raise ValueError("%s is not a plain 2-tuple: %r" % (name, value))
    return value


def _record(name, record):
    _exact_str(name, "name")
    _exact_tables()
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
    _exact_str(owner, "owner")
    if sized is not None:
        _exact_int(sized, "sized", 1 << 128, -(1 << 128))
    _exact_list(ops, "ops")
    _exact_tables()
    if sized is None:
        ops.append(("dispose_string", owner, "short"))
    else:
        ops.append(("dispose_string", owner, "sized", sized))


def _reset_buffer(field, buf, ops):
    _exact_str(field, "field")
    _exact_tuple(buf, "buf", 3)
    _exact_list(ops, "ops")
    _exact_tables()
    begin, end_differs, size = buf
    if end_differs:
        ops.append(("reset_end", field))
    if begin:
        ops.append(("free_buffer", field, size))


def _free_buffer(field, buf, ops):
    _exact_str(field, "field")
    _exact_tuple(buf, "buf", 3)
    _exact_list(ops, "ops")
    _exact_tables()
    begin, _end_differs, size = buf
    if begin:
        ops.append(("free_buffer", field, size))


def _teardown_record(record, index, ops):
    _exact_tuple(record, "record", 6)
    _exact_int(index, "index", 1 << 128, -(1 << 128))
    _exact_list(ops, "ops")
    _exact_tables()
    elem, count_strings, strvec, strvec_buf, flag_00, buf_50 = record
    if elem is not None:
        ops.append(("member_call", f"record{index}+0x210", RECORD_CALL))
        ops.append(("free", f"record{index}+0x210", RECORD_ELEM_SIZE))
    for i, sized in enumerate(reversed(count_strings)):
        _dispose_string(f"record{index}+0x1f0[{i}]", sized, ops)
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
    _exact_dict(obj, "obj")
    _exact_tables()
    members = _members("obj", obj, (
        "ptr_1f0", "flag_148", "buf_198", "records", "record_array",
        "flag_c8", "buf_118", "buf_98", "buf_80", "strvec_68",
        "buf_68", "buf_50", "elems_38", "buf_38", "elems_08",
        "buf_08"))
    ptr_1f0 = members["ptr_1f0"]
    flag_148 = _bool("obj.flag_148", members["flag_148"])
    buf_198 = _buffer("obj.buf_198", members["buf_198"], True)
    records = [_record("obj.records[%d]" % i, record)
               for i, record in enumerate(
                   _vector("obj.records", members["records"]))]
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

    ops = []
    if ptr_1f0 is not None:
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
        if member is not None:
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
