#!/usr/bin/env python3
"""Model of node #115 routine 0x5d4dc00: chain reset and dispatch.

The routine tears down a chain held by its fourth argument, resets
that struct, calls the second argument's vtable slot 0x30, and
dispatches through callee 0x5eeea60, with an acquire/release pair
around the dispatch only when the lookup result's first byte is
zero. Callees are injectable so the model can be tested without
the target binary; only argument lists and call order are pinned.

Fourth-struct reset, exactly as in the binary: +0x10 = 0,
+0x18 = the address of the struct's own +0x08 field, +0x20 = that
same address, +0x28 = 0. The sentinel "struct+0x08" stands for
that address in the model.
"""

INLINE = "struct+0x08"
MASK64 = (1 << 64) - 1


class ModelError(ValueError):
    """Raised on null or malformed model inputs (stated openly)."""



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
        if not -(1 << 512) <= value <= (1 << 512):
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


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_str(INLINE, "inline")
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))

def _exact(value, name, mask):
    # Read a native field exactly: bool/float spellings never alias.
    if type(value) is not int:
        raise ModelError("%s must be an exact integer" % name)
    return value & mask


def _inline_flag(value):
    if type(value) is not bool and type(value) is not int:
        raise ValueError("value must be an exact bool or integer byte")
    # The SSO pointer-equality outcome: a bool or an exact byte.
    if type(value) is bool:
        return value
    return _exact(value, "inline flag", 0xFF) != 0


class ChainString:
    """One SSO string: pointer field plus capacity-or-inline-buffer.

    ``inline`` is True when the pointer field equals the address of
    the string's own +0x10-equivalent field, i.e. the string lives
    inline and frees nothing.
    """

    def __init__(self, pointer, capacity, inline):
        if type(pointer) is bool or type(pointer) is float or (isinstance(pointer, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(pointer) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("pointer must be exact")
        if isinstance(capacity, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(capacity) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("capacity must be exact")
        if type(inline) is not bool and type(inline) is not int:
            raise ValueError("inline must be an exact bool or integer byte")
        self.pointer = pointer
        self.capacity = capacity
        self.inline = inline

    def dispose(self, trace):
        _exact_list(trace, "trace")
        if _inline_flag(self.inline):
            return
        capacity = _exact(self.capacity, "string capacity", MASK64)
        trace.append(("delete", self.pointer, (capacity + 1) & MASK64))


class ChainNode:
    """One chain node: next pointer, dispose argument, two strings."""

    def __init__(self, next_node, field18, string40, string20):
        if next_node is not None:
            _exact_obj(next_node, "next_node")
        if type(field18) is bool or type(field18) is float or (isinstance(field18, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(field18) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("field18 must be exact")
        _exact_obj(string40, "string40")
        _exact_obj(string20, "string20")
        self.next_node = next_node
        self.field18 = field18
        self.string40 = string40
        self.string20 = string20


class FourthStruct:
    """The fourth argument: chain head at +0x10 plus reset fields."""

    def __init__(self, head):
        if head is not None:
            _exact_obj(head, "head")
        self.head = head
        self.field10 = None
        self.field18 = None
        self.field20 = None
        self.field28 = None


class LookupResult:
    """The 0x5eee790 return value: first byte plus +0x28 qword."""

    def __init__(self, first_byte, field28):
        if isinstance(first_byte, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(first_byte) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("first_byte must be exact")
        if isinstance(field28, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(field28) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("field28 must be exact")
        self.first_byte = first_byte
        self.field28 = field28


class ProduceResult:
    """The vtable slot 0x30 return value: only +0x8d8 is read."""

    def __init__(self, field8d8):
        if type(field8d8) is bool or type(field8d8) is float or (isinstance(field8d8, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(field8d8) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("field8d8 must be exact")
        self.field8d8 = field8d8


def run(first_object, second_object, third_value, fourth_struct,
        lookup, dispose, produce, acquire, dispatch, release):
    """Run the modelled routine. Returns (return_value, trace).

    ``lookup`` takes the third value; ``dispose`` takes a node's
    +0x18 field; ``produce`` takes the second object; ``acquire``
    and ``release`` take the saved first object + 0x700 (the model
    forms that address from the integer ``first_object`` base);
    ``dispatch`` takes (produce +0x8d8, lookup result, third
    value, fourth struct). The trace records every modelled call
    in order. None is the model's null object. The first object must
    be an integer base. This input check is a harness precondition.
    Integer return values on the acquired path model the bits in EAX.
    """
    if type(second_object) is bool or type(second_object) is float or (isinstance(second_object, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(second_object) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("second_object must be exact")
    if type(third_value) is bool or type(third_value) is float or (isinstance(third_value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(third_value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("third_value must be exact")
    if type(fourth_struct) is bool or type(fourth_struct) is float or (isinstance(fourth_struct, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(fourth_struct) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("fourth_struct must be exact")
    _exact_callable(lookup, "lookup")
    _exact_callable(dispose, "dispose")
    _exact_callable(produce, "produce")
    if not callable(acquire):
        raise ValueError("acquire must be callable")
    _exact_callable(dispatch, "dispatch")
    if not callable(release):
        raise ValueError("release must be callable")
    _exact_tables()
    if fourth_struct is None or second_object is None:
        raise ModelError("null struct or second object")
    first_object = _exact(first_object, "first object", MASK64)
    # Validate the chain's string capacities before lookup/dispose so
    # a malformed spelling is refused with no callee run and no node
    # torn down; inline strings never read their capacity slot.
    seen = set()
    node = fourth_struct.head
    while node is not None:
        if id(node) in seen:
            raise ModelError("cycle in chain")
        seen.add(id(node))
        for string in (node.string40, node.string20):
            if not _inline_flag(string.inline):
                _exact(string.capacity, "string capacity", MASK64)
        node = node.next_node
    trace = []
    lookup_result = lookup(third_value)
    trace.append(("lookup", third_value))

    node = fourth_struct.head
    while node is not None:
        argument = node.field18
        dispose(argument)
        trace.append(("dispose", argument))
        # 0x5d4dc45 reads the link after dispose, before either delete.
        next_node = node.next_node
        node.string40.dispose(trace)
        node.string20.dispose(trace)
        trace.append(("delete-node", node, 0x60))
        node = next_node

    fourth_struct.head = None  # the same +0x10 slot used to start the walk
    fourth_struct.field10 = 0
    fourth_struct.field18 = INLINE
    fourth_struct.field20 = INLINE
    fourth_struct.field28 = 0
    trace.append(("reset", fourth_struct))

    produced = produce(second_object)
    trace.append(("produce", second_object))

    if lookup_result is None:
        return 0, trace
    if _exact(lookup_result.field28, "field28", MASK64) == 0:
        return 0, trace
    if _exact(lookup_result.first_byte, "first byte", 0xFF) == 0:
        acquire_arg = (first_object + 0x700) & MASK64
        acquire(acquire_arg)
        trace.append(("acquire", acquire_arg))
        value = dispatch(produced.field8d8, lookup_result,
                         third_value, fourth_struct)
        trace.append(("dispatch", produced.field8d8, lookup_result,
                      third_value, fourth_struct))
        release(acquire_arg)
        trace.append(("release", acquire_arg))
        # MOV EAX,EBX before release, then MOV EBX,EAX (AT&T order).
        return _exact(value, "dispatch return", 0xFFFFFFFF), trace
    value = dispatch(produced.field8d8, lookup_result,
                     third_value, fourth_struct)
    trace.append(("dispatch", produced.field8d8, lookup_result,
                  third_value, fourth_struct))
    return value, trace
