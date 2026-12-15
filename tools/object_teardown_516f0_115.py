"""Python model of node #115 routine 0x5d516f0 (RE-001 object teardown).

The routine takes an object pointer and returns nothing. It frees the
object's heap members in a fixed order through a sized delete, and it
never frees the object itself. The model records each free as an
operation instead of freeing memory: ("delete", pointer, size) for a
sized-delete call, and ("teardown_call", value) for the internal
callee 0x5d4c8d0, which is pinned by call shape only.

A string is (pointer, capacity, is_heap): heap form frees
(pointer, capacity + 1); short form frees nothing. A buffer is
(begin, end) with begin None meaning null: null begin frees nothing,
otherwise it frees (begin, end - begin). Loop elements and records
are plain dicts keyed by member offset; the linked list is a chain
of Node objects carrying a pointer token, a teardown argument
(field_18) and a successor.
"""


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
    _exact_int(MASK64, "mask64", 1 << 64, -(1 << 63))
    _exact_tuple(_REQUIRED, " required")
    _exact_pinned(_REQUIRED, " required")

def _qword(name, value):
    """Read a capacity/pointer field at native qword width."""
    _exact_str(name, "name")
    _exact_int(value, "value", 1 << 128, -(1 << 128))
    _exact_tables()
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


class String:
    """A string member: heap form carries (pointer, capacity)."""

    def __init__(self, pointer, capacity, is_heap):
        self.pointer = pointer
        self.capacity = capacity
        self.is_heap = is_heap


class Node:
    """A node of the +0xa8 list: pointer token, field_18, successor."""

    def __init__(self, pointer, field_18, nxt=None):
        self.pointer = pointer
        self.field_18 = field_18
        self.next = nxt


def _read_string(name, string):
    """Snapshot one string member; return its delete op or None.

    The shape is read exactly: a plain String whose is_heap flag is a
    plain bool. A heap string's pointer and capacity are qwords. A
    short string's pointer and capacity are never read by the
    routine, so they stay unread here too.
    """
    _exact_str(name, "name")
    _exact_tables()
    if type(string) is not String:
        raise ValueError("%s is not a String: %r" % (name, string))
    is_heap = string.is_heap
    if type(is_heap) is not bool:
        raise ValueError("%s.is_heap is not a bool: %r" % (name, is_heap))
    if not is_heap:
        return None
    pointer = _qword(name + ".pointer", string.pointer)
    size = (_qword(name + ".capacity", string.capacity) + 1) & MASK64
    return ("delete", pointer, size)


def _read_buffer(name, buf):
    """Snapshot one (begin, end) buffer; return its delete op or None.

    The buffer must be a plain 2-tuple. A null begin (None, or a
    begin that reads as null at qword width) frees nothing and the
    end load is skipped, so end stays unread on that arm.
    """
    _exact_str(name, "name")
    _exact_tables()
    if type(buf) is not tuple or len(buf) != 2:
        raise ValueError("%s is not a (begin, end) tuple: %r" % (name, buf))
    begin, end = buf
    if begin is None:
        return None
    begin = _qword(name + ".begin", begin)
    if begin == 0:
        return None  # reads as null: the end load is skipped
    end = _qword(name + ".end", end)
    return ("delete", begin, (end - begin) & MASK64)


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
        if key in required and type(key) is not str:
            raise ValueError(
                "%s key is not a plain str: %r" % (name, key))
    members = {}
    for key in required:
        if key not in mapping:
            raise ValueError("%s is missing %r" % (name, key))
        members[key] = mapping[key]
    return members


def _read_elements(name, elements, string_keys, ops):
    """Snapshot one element/record vector, appending delete ops."""
    _exact_str(name, "name")
    _exact_tuple(string_keys, "string_keys")
    for _key in string_keys:
        _exact_str(_key, "string key")
    _exact_list(ops, "ops")
    _exact_tables()
    if type(elements) is not list:
        raise ValueError("%s is not a plain list: %r" % (name, elements))
    for index, element in enumerate(elements):
        label = "%s[%d]" % (name, index)
        members = _members(label, element, string_keys)
        for key in string_keys:
            op = _read_string(label + "." + key, members[key])
            if op is not None:
                ops.append(op)


def _read_chain(name, node, ops):
    """Snapshot the +0xa8 list exactly, appending ops in native order.

    Every node must be a plain Node with a qword pointer token,
    visited exactly once (no sharing, no cycles); field_18 is passed
    to the callee as-is, pinned by call shape only.
    """
    _exact_str(name, "name")
    _exact_list(ops, "ops")
    _exact_tables()
    seen = set()
    while node is not None:
        if type(node) is not Node:
            raise ValueError("%s node is not a Node: %r" % (name, node))
        if id(node) in seen:
            raise ValueError("%s chain revisits a node: %r" % (name, node))
        seen.add(id(node))
        pointer = _qword(name + ".pointer", node.pointer)
        field_18 = node.field_18
        nxt = node.next
        ops.append(("teardown_call", field_18))
        ops.append(("delete", pointer, 0x30))
        node = nxt


_REQUIRED = ("str_160", "str_138", "buf_110", "buf_f8", "elems_e0",
             "buf_e0", "records_c8", "buf_c8", "list_a8", "elems_80",
             "buf_80", "str_28", "str_08")


def object_teardown(obj):
    """Run the ten phases of 0x5d516f0 over obj; return the op list.

    The object must be a plain dict carrying every member the routine
    reads under a plain-str key; extra members are never read and
    stay unread. Every shape is read exactly while the op list is
    built, so a malformed member is refused with ValueError and no
    partial op list escapes.
    """
    _exact_dict(obj, "obj")
    _exact_tables()
    members = _members("obj", obj, _REQUIRED)
    ops = []

    def add(op):
        if op is not None:
            ops.append(op)

    add(_read_string("str_160", members["str_160"]))
    add(_read_string("str_138", members["str_138"]))
    add(_read_buffer("buf_110", members["buf_110"]))
    add(_read_buffer("buf_f8", members["buf_f8"]))
    _read_elements("elems_e0", members["elems_e0"],
                   ("str_38", "str_18"), ops)
    add(_read_buffer("buf_e0", members["buf_e0"]))
    _read_elements("records_c8", members["records_c8"],
                   ("str_100", "str_e0", "str_50", "str_30"), ops)
    add(_read_buffer("buf_c8", members["buf_c8"]))
    _read_chain("list_a8", members["list_a8"], ops)
    _read_elements("elems_80", members["elems_80"], ("str_08",), ops)
    add(_read_buffer("buf_80", members["buf_80"]))
    add(_read_string("str_28", members["str_28"]))
    add(_read_string("str_08", members["str_08"]))
    return ops


def empty_obj():
    """An object with every member short-form, null or empty."""
    _exact_tables()
    short = lambda: String(None, 0, False)
    return {
        "str_160": short(),
        "str_138": short(),
        "buf_110": (None, 0),
        "buf_f8": (None, 0),
        "elems_e0": [],
        "buf_e0": (None, 0),
        "records_c8": [],
        "buf_c8": (None, 0),
        "list_a8": None,
        "elems_80": [],
        "buf_80": (None, 0),
        "str_28": short(),
        "str_08": short(),
    }
