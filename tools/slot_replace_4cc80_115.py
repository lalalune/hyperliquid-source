"""Python model of the node #115 slot replace routine (0x5d4cc80).

The routine replaces the node held in one slot. It takes an
owner in rdi (returned unchanged), a key object in rsi, two
values in rdx and rcx, and a slot pointer in r8 (the address
of a pointer variable, not the node itself). The key object's
flag byte at +0x4c9 selects which of two node shapes is built
and which insert callee runs; the slot's old node, when
present, is released through its vtable slot +0x8, and the new
node is then announced to the owner through its vtable slot
+0x38. The insert callees, the release, and the notify call
are opaque here: only their argument lists and order are
pinned. The stack canary check before the return is not
modelled: it cannot change the observable semantics on the
non-fault path.
"""

NODE_SIZE = 0x70
FLAG_OFFSET = 0x4C9
VTABLE_FLAG_ZERO = 0x64D2C38
VTABLE_FLAG_NONZERO = 0x64D2CA0
INSERT_CALLEE_FLAG_ZERO = 0x606C680
INSERT_CALLEE_FLAG_NONZERO = 0x606EF50
REPORT_CALLEE = 0x61CF670
OPERATOR_NEW = 0x63F0DD0
# The null-slot report block, as four qwords on the stack:
# message pointer, message length, path pointer, zero.
REPORT_BLOCK = (0x960EE0, 0x20, 0x4376FD, 0)
REPORT_MESSAGE = b"stats_iterator not preallocated."
REPORT_PATH = b"/home/ubuntu/hl/code_Mainnet/z_vendor/futures-channel/src/oneshot.rs"
# Register arguments of the report call besides the block:
# esi = 4, edx = 0, rcx = &block, r8 = &block + 0x10, r9 = 0.
REPORT_REGS = {"esi": 4, "edx": 0, "r9": 0}

FIELD_ADDR = "field_addr"
_MASK64 = (1 << 64) - 1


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
    _exact_str(FIELD_ADDR, "field addr")
    _exact_int(FLAG_OFFSET, "flag offset", 1 << 512, -(1 << 512))
    _exact_int(INSERT_CALLEE_FLAG_NONZERO, "insert callee flag nonzero", 1 << 512, -(1 << 512))
    _exact_int(INSERT_CALLEE_FLAG_ZERO, "insert callee flag zero", 1 << 512, -(1 << 512))
    _exact_int(NODE_SIZE, "node size", 1 << 512, -(1 << 512))
    _exact_int(OPERATOR_NEW, "operator new", 1 << 512, -(1 << 512))
    _exact_tuple(REPORT_BLOCK, "report block")
    _exact_pinned(REPORT_BLOCK, "report block")
    _exact_int(REPORT_CALLEE, "report callee", 1 << 512, -(1 << 512))
    _exact_bytes(REPORT_MESSAGE, "report message")
    _exact_bytes(REPORT_PATH, "report path")
    _exact_dict(REPORT_REGS, "report regs")
    _exact_pinned(REPORT_REGS, "report regs")
    _exact_int(VTABLE_FLAG_NONZERO, "vtable flag nonzero", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_FLAG_ZERO, "vtable flag zero", 1 << 512, -(1 << 512))
    _exact_int(_MASK64, " mask64", 1 << 512, -(1 << 512))

def _exact_qword(value, name):
    """Read a native qword field/operand at exact integer width.

    Integer spellings wrap mod 2**64 and a bool must not alias
    1; opaque non-integer value tokens pass through unchanged.
    """
    if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("value must be exact")
    _exact_str(name, "name")
    if isinstance(value, bool):
        raise ValueError("%s must not be a bool" % name)
    if isinstance(value, int):
        return value & _MASK64
    return value


def _is_null_pointer(value, name):
    """True for a null pointer spelling: None or a qword zero."""
    if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("value must be exact")
    _exact_str(name, "name")
    if value is None:
        return True
    if isinstance(value, bool):
        raise ValueError("%s pointer must not be a bool" % name)
    if isinstance(value, int):
        return value & _MASK64 == 0
    return False


class Key:
    """A key object carrying only its +0x4c9 flag byte."""

    def __init__(self, flag_byte):
        if type(flag_byte) not in (bool, int):
            raise ValueError("flag_byte must be an exact bool or integer")
        self.flag_byte = flag_byte


class Node:
    """A freshly allocated node: its fields as written by the routine."""

    def __init__(self):
        self.fields = {}


class RecordingHooks:
    """Stand-in callees that record every call in order."""

    def __init__(self):
        self.events = []

    def alloc(self, size):
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        self.events.append(("alloc", size))
        return Node()

    def insert_a(self, node, a, b):
        _exact_obj(node, "node")
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        if type(b) is bool or type(b) is float or (isinstance(b, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(b) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("b must be exact")
        self.events.append(("insert_a", node, a, b))

    def insert_b(self, node, a, b):
        _exact_obj(node, "node")
        if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("a must be exact")
        if type(b) is bool or type(b) is float or (isinstance(b, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(b) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("b must be exact")
        self.events.append(("insert_b", node, a, b))

    def release(self, node):
        _exact_obj(node, "node")
        self.events.append(("release", node))

    def notify(self, owner, node):
        if type(owner) is bool or type(owner) is float or (isinstance(owner, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(owner) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("owner must be exact")
        _exact_obj(node, "node")
        self.events.append(("notify", owner, node))

    def report(self, block, regs):
        _exact_tuple(block, "block")
        _exact_dict(regs, "regs")
        self.events.append(("report", block, regs))


def slot_replace(owner, key, a, b, slot, hooks):
    """Replace the node in slot, following 0x5d4cc80.

    slot is None (a null slot pointer) or a one-element list
    holding the current node or None. Returns the owner.
    """
    if type(owner) is bool or type(owner) is float or (isinstance(owner, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(owner) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("owner must be exact")
    if key is not None:
        _exact_obj(key, "key")
    if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("a must be exact")
    if type(b) is bool or type(b) is float or (isinstance(b, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(b) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("b must be exact")
    if slot is not None and type(slot) not in (int, list):
        raise ValueError("slot must be an exact slot")
    _exact_obj(hooks, "hooks")
    _exact_tables()
    if _is_null_pointer(slot, "slot"):
        # The binary builds the report block and calls the
        # report callee, then returns the owner unchanged:
        # no allocation, no slot write, no release, no notify.
        hooks.report(REPORT_BLOCK, REPORT_REGS)
        return owner
    if _is_null_pointer(key, "key"):
        # The binary reads the flag byte unconditionally once
        # the slot pointer is non-null; there is no null check.
        raise ValueError("key object must be non-null: the routine "
                         "reads its +0x4c9 flag byte unconditionally")
    # Validate the flag byte and the two qword values before
    # allocating, so a malformed operand leaves no node behind:
    # the flag is one byte and a/b are stored as qwords at
    # +0x10/+0x18 (wide spellings wrap, bools do not alias 1).
    if not isinstance(slot, list) or len(slot) != 1:
        raise ValueError("slot must be a one-element list holding "
                         "the current node or None")
    # The old node slot is read before allocating too, so a
    # bool old node refuses with no node left behind.
    _is_null_pointer(slot[0], "old node")
    if type(key.flag_byte) is not int:
        raise ValueError("flag byte must be an exact integer")
    a = _exact_qword(a, "value a")
    b = _exact_qword(b, "value b")
    node = hooks.alloc(NODE_SIZE)
    flag_zero = (key.flag_byte & 0xFF) == 0
    node.fields[0x00] = VTABLE_FLAG_NONZERO
    if flag_zero:
        node.fields[0x00] = VTABLE_FLAG_ZERO
    else:
        # Only the flag-nonzero path zeroes +0x08; the
        # flag-zero path leaves it untouched by this routine.
        node.fields[0x08] = 0
    node.fields[0x10] = a
    node.fields[0x18] = b
    node.fields[0x28] = 0
    node.fields[0x30] = 0
    node.fields[0x38] = (FIELD_ADDR, 0x28)
    node.fields[0x40] = (FIELD_ADDR, 0x28)
    node.fields[0x48] = 0
    node.fields[0x50] = 0
    node.fields[0x54] = 0
    node.fields[0x58] = 0
    node.fields[0x60] = 1
    node.fields[0x68] = key
    if flag_zero:
        hooks.insert_a(node, a, b)
    else:
        hooks.insert_b(node, a, b)
    old = slot[0]
    old_is_null = _is_null_pointer(old, "old node")
    slot[0] = node
    if not old_is_null:
        hooks.release(old)
    hooks.notify(owner, node)
    return owner
