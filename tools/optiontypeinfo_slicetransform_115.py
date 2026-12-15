"""Model of the node #115 OptionTypeInfo::AsCustomSharedPtr<SliceTransform>
builder (0x6083a90) and its create hooks (manager 0x607d190, invoker
0x60809e0, create host 0x61ca3d0, registry find 0x61c9d70, once
initializer 0x61ccfa0).

Pinned against work/hl-node-115.bin (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
The record layout, the copy helper, the Status move and the
counted-release shape are shared with the SystemClock sibling
(open PR #3715); the create host's dispatch is this builder's own:
translator -> registry find -> entry factory -> shared_ptr install,
with the three code-4 error arms.
"""

MANAGER = 0x607D190
INVOKER = 0x60809E0
TYPEINFO = 0x64D3018
TYPEINFO_NAME = 0x976100
COPY_HELPER = 0x5E332C0
RECORD_DTOR = 0x5D3F950
RELEASE = 0x5D350C0
DISPOSE_HELPER = 0x5D35070
TRANSLATOR = 0x609E510
SECOND_TRANSLATOR = 0x609E2D0
STATUS_BUILDER = 0x61CF670
REGISTRY_FIND = 0x61C9D70
DEFAULT_INIT = 0x61CCFA0
CONTROL_TABLE = 0x64D7888
CONTROL_TYPEINFO = 0x64D75C0
CONTROL_TYPEINFO_NAME = 0x97E600
PACKED_COUNTS = 0x100000001
ONCE_CONTROL = 0x6508928
ATOMICITY_SELECTOR = 0x64ED290
HASH_SEED = 0xC70F6907
HASH_THRESHOLD = 0x14
TYPE_NAME = b"SliceTransform"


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
    _exact_int(ATOMICITY_SELECTOR, "atomicity selector", 1 << 64, -(1 << 63))
    _exact_int(CONTROL_TABLE, "control table", 1 << 64, -(1 << 63))
    _exact_int(CONTROL_TYPEINFO, "control typeinfo", 1 << 64, -(1 << 63))
    _exact_int(CONTROL_TYPEINFO_NAME, "control typeinfo name", 1 << 64, -(1 << 63))
    _exact_int(COPY_HELPER, "copy helper", 1 << 64, -(1 << 63))
    _exact_int(DEFAULT_INIT, "default init", 1 << 64, -(1 << 63))
    _exact_int(DISPOSE_HELPER, "dispose helper", 1 << 64, -(1 << 63))
    _exact_int(HASH_SEED, "hash seed", 1 << 64, -(1 << 63))
    _exact_int(HASH_THRESHOLD, "hash threshold", 1 << 64, -(1 << 63))
    _exact_int(INVOKER, "invoker", 1 << 64, -(1 << 63))
    _exact_int(MANAGER, "manager", 1 << 64, -(1 << 63))
    _exact_int(ONCE_CONTROL, "once control", 1 << 64, -(1 << 63))
    _exact_int(PACKED_COUNTS, "packed counts", 1 << 64, -(1 << 63))
    _exact_int(RECORD_DTOR, "record dtor", 1 << 64, -(1 << 63))
    _exact_int(REGISTRY_FIND, "registry find", 1 << 64, -(1 << 63))
    _exact_int(RELEASE, "release", 1 << 64, -(1 << 63))
    _exact_int(SECOND_TRANSLATOR, "second translator", 1 << 64, -(1 << 63))
    _exact_int(STATUS_BUILDER, "status builder", 1 << 64, -(1 << 63))
    _exact_int(TRANSLATOR, "translator", 1 << 64, -(1 << 63))
    _exact_int(TYPEINFO, "typeinfo", 1 << 64, -(1 << 63))
    _exact_int(TYPEINFO_NAME, "typeinfo name", 1 << 64, -(1 << 63))
    _exact_bytes(TYPE_NAME, "type name")

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 128, -(1 << 128))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _bytes(value, name):
    _exact_str(name, "name")
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be exact bytes-like")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, memoryview):
        try:
            return value.cast("B").tobytes()
        except (TypeError, ValueError):
            raise ValueError("%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)


def build_record(offset, verification, flags):
    """The 0xb8-byte record the builder 0x6083a90 writes.

    The +0x04 padding dword is never written by the builder or by
    the copy helper, so it is absent from the model.
    """
    _exact_int(offset, "offset", 1 << 128, -(1 << 128))
    _exact_int(verification, "verification", 1 << 128, -(1 << 128))
    _exact_int(flags, "flags", 1 << 128, -(1 << 128))
    _exact_tables()
    return {
        "+0x00": _exact(offset, "record offset", 0xFFFFFFFF),
        "+0x08": 0,
        "+0x10": 0,
        "+0x18": MANAGER,
        "+0x20": INVOKER,
        "+0x28": 0,
        "+0x30": 0,
        "+0x38": 0,
        "+0x40": 0,
        "+0x48": 0,
        "+0x50": 0,
        "+0x58": 0,
        "+0x60": 0,
        "+0x68": 0,
        "+0x70": 0,
        "+0x78": 0,
        "+0x80": 0,
        "+0x88": 0,
        "+0x90": 0,
        "+0x98": 0,
        "+0xa0": 0,
        "+0xa8": 22,
        "+0xac": _exact(verification, "verification", 0xFFFFFFFF),
        "+0xb0": _exact(flags, "flags", 0xFFFFFFFF),
    }


def builder_temp_cleanup():
    """The builder's normal-path cleanup (sites 0x6083b90..0x6083c19).

    Six manager-op-3 destroys: the stack functor, then each of the
    temporary record's five std::function members in turn. Every one
    is a proven no-op: the lambda captures nothing (its manager's op
    3 returns 0 without touching memory) and the other four members
    are zero. The record destructor 0x5d3f950 runs only on the
    landing pad. Returns (code, writes): the builder writes nothing
    after the copy.
    """
    _exact_tables()
    return 0, []


def manager(op, functor_ptr=None):
    """The std::function manager 0x607d190.

    Op 0 returns the typeinfo object 0x64d3018; op 1 copies the
    functor pointer; ops 2 (clone), 3 (destroy) and anything else
    return 0 without touching memory.
    """
    _exact_int(op, "op", 1 << 128, -(1 << 128))
    if op & 0xFFFFFFFF == 1 and functor_ptr is not None:
        _exact_int(functor_ptr, "functor_ptr", 1 << 128, -(1 << 128))
    _exact_tables()
    op = _exact(op, "manager op", 0xFFFFFFFF)
    if op == 0:
        return TYPEINFO, 0
    if op == 1:
        return (None if functor_ptr is None
                else _exact(functor_ptr, "functor pointer")), 0
    return None, 0


def copy_record(out, src):
    """The record-copy helper 0x5e332c0, as pinned by open PR #3715.

    Copies the 4-byte offset, then for each of the five
    std::function members (+0x08/+0x28/+0x48/+0x68/+0x88) zeroes
    the destination member, clones it through the source member's
    manager with op 2 when the manager is non-null, and copies the
    manager+invoker pair; then copies type+verification (8 bytes at
    +0xa8) and flags (4 bytes at +0xb0). The +0x04 padding is never
    written.
    """
    _exact_dict(out, "out")
    _exact_dict(src, "src")
    _exact_tables()
    if type(out) is not dict or type(src) is not dict:
        raise ValueError("record copy needs exact record dicts")
    # Validate the whole source record into a plan before
    # writing any destination field.
    plan = {"+0x00": _exact(src["+0x00"], "record offset", 0xFFFFFFFF)}
    for member in ("+0x08", "+0x28", "+0x48", "+0x68", "+0x88"):
        src_member = src.get(member, 0)
        if isinstance(src_member, dict) \
                and src_member.get("manager") is not None:
            plan[member] = {
                "functor": (None if src_member.get("functor") is None
                            else _exact(src_member["functor"], "functor")),
                "manager": _exact(src_member["manager"], "manager"),
                "invoker": _exact(src_member["invoker"], "invoker")}
        elif src_member is None or type(src_member) is int \
                and src_member == 0 or isinstance(src_member, dict):
            plan[member] = {"functor": None, "manager": None,
                            "invoker": None}
        else:
            raise ValueError("record member must be a function record")
    for field in ("+0x10", "+0x30", "+0x38", "+0x40", "+0x50", "+0x58",
                  "+0x60", "+0x70", "+0x78", "+0x80", "+0x90", "+0x98",
                  "+0xa0"):
        plan[field] = _exact(src.get(field, 0), "record field")
    plan["+0xa8"] = _exact(src["+0xa8"], "record type", 0xFFFFFFFF)
    plan["+0xac"] = _exact(src["+0xac"], "verification", 0xFFFFFFFF)
    plan["+0xb0"] = _exact(src["+0xb0"], "flags", 0xFFFFFFFF)
    for member in ("+0x08", "+0x28", "+0x48", "+0x68", "+0x88"):
        if plan[member]["manager"] is not None:
            manager(2)
    out.update(plan)
    return out


class Status:
    """A RocksDB Status: (code, subcode, state-string-or-None)."""

    def __init__(self, code=0, subcode=0, state=None):
        self.code = _exact(code, "status code", 0xFF)
        self.subcode = _exact(subcode, "status subcode", 0xFF)
        if state is not None and type(state) not in (str, bytes):
            raise ValueError("status state must be exact text/bytes")
        self.state = state

    def is_empty(self):
        return (_exact(self.code, "status code", 0xFF) == 0
                and _exact(self.subcode, "status subcode", 0xFF) == 0
                and self.state is None)

    def __repr__(self):
        return "Status(%d, %d, %r)" % (self.code, self.subcode, self.state)


def status_move(dst, src):
    """The Status move-assignment 0x5fcdf70, as pinned by #3715.

    Copies code and subcode, moves the state string, and zeroes the
    source's subcode and state (its code byte is left alone).
    A self-move is a no-op.
    """
    _exact_tables()
    if not isinstance(dst, Status) or not isinstance(src, Status):
        raise ValueError("status move needs Status values")
    if dst is src:
        return dst
    code = _exact(src.code, "status code", 0xFF)
    subcode = _exact(src.subcode, "status subcode", 0xFF)
    if src.state is not None and type(src.state) not in (str, bytes):
        raise ValueError("status state must be exact text/bytes")
    dst.code = code
    dst.subcode = subcode
    dst.state = src.state
    src.subcode = 0
    src.state = None
    return dst


def status_from_message(code, msg1, msg2):
    """The two-slice Status builder 0x61cf670 (by contract).

    Builds a Status with the given code, subcode 0, and a message
    made of the two slices joined by the builder's separator. The
    exact separator is the builder's business and is not pinned
    here; the model joins with a single space.
    """
    _exact_int(code, "code", 1 << 128, -(1 << 128))
    _exact_tables()
    msg1 = _bytes(msg1, "first message slice")
    msg2 = _bytes(msg2, "second message slice")
    if msg1 and msg2:
        state = msg1 + b" " + msg2
    elif msg1:
        state = msg1
    else:
        state = msg2
    return Status(code=code, subcode=0, state=state)


class CountedBase:
    """A _Sp_counted_base control block: use/weak counts plus the
    dispose/destroy hooks the _M_release helper 0x5d350c0 calls."""

    def __init__(self, use=1, weak=1, dispose=None, destroy=None,
                 table=CONTROL_TABLE):
        self.use = _exact(use, "use count", 0xFFFFFFFF)
        self.weak = _exact(weak, "weak count", 0xFFFFFFFF)
        self.table = _exact(table, "control table")
        for hook in (dispose, destroy):
            if hook is not None and not callable(hook):
                raise ValueError("control hooks must be callable or None")
        self.dispose = dispose
        self.destroy = destroy
        self.disposed = False
        self.destroyed = False

    def packed(self):
        return (_exact(self.use, "use count", 0xFFFFFFFF)
                | (_exact(self.weak, "weak count", 0xFFFFFFFF) << 32))

    def release(self, selector_zero, dispose_helper):
        """_M_release 0x5d350c0, as pinned by open PR #3674.

        packed == 0x100000001: zero the counts, call dispose
        (vtable slot 0x10) then destroy (vtable slot 0x18).
        Otherwise decrement the use count (lock xadd when the
        0x64ed290 selector byte is 0, plain decrement otherwise);
        when the old use-count was 1, call the dispose helper
        (0x5d35070). Returns True when the object was disposed,
        else False.
        """
        if type(selector_zero) is not bool:
            _exact(selector_zero, "selector", 0xFF)
        use = _exact(self.use, "use count", 0xFFFFFFFF)
        weak = _exact(self.weak, "weak count", 0xFFFFFFFF)
        if use == 0:
            raise ValueError("release of a zero use count")
        if (use, weak) == (1, 1):
            # Hooks validate before the counts are zeroed.
            for hook in (self.dispose, self.destroy):
                if hook is not None and not callable(hook):
                    raise ValueError("control hooks must be callable")
            self.use = 0
            self.weak = 0
            self._dispose()
            self._destroy()
            return True
        if use == 1 and not callable(dispose_helper):
            raise ValueError("dispose helper must be callable")
        old_use = use
        # selector_zero only chooses the atomic vs plain decrement;
        # the resulting count is the same either way.
        self.use = old_use - 1
        if old_use == 1:
            dispose_helper(self)
            self.disposed = True
            return True
        return False

    def _dispose(self):
        self.disposed = True
        if self.dispose is not None:
            self.dispose(self)

    def _destroy(self):
        self.destroyed = True
        if self.destroy is not None:
            self.destroy(self)


class SharedPtr:
    """A 16-byte shared_ptr slot: (object, control block)."""

    def __init__(self, obj=None, control=None):
        if (obj is None) != (control is None):
            raise ValueError("shared_ptr pair must be both set or empty")
        if control is not None and not isinstance(control, CountedBase):
            raise ValueError("control must be a CountedBase")
        self.obj = obj
        self.control = control

    def release(self):
        """Release this slot the way the invoker's "id" path and the
        host's empty-name path do: zero the slot, then _M_release
        the old control block when non-null."""
        control = self.control
        if control is not None and not isinstance(control, CountedBase):
            raise ValueError("control must be a CountedBase")
        self.obj = None
        self.control = None
        if control is not None:
            control.release(True, lambda c: c._dispose())


def invoker(out, config_options, id_string, name_string, dest, host):
    """The std::function _M_invoke 0x60809e0.

    If the id string is exactly b"id" and the name is empty, release
    the destination shared_ptr and return an empty Status without
    calling the host. Otherwise forward to the create host with
    (out, config_options, name_string, *dest_slot) and return out.
    The functor argument is discarded: the lambda is empty.
    """
    _exact_tables()
    id_string = _bytes(id_string, "id string")
    name_string = _bytes(name_string, "name string")
    if not isinstance(out, Status):
        raise ValueError("out must be a Status")
    if type(dest) is not list or len(dest) != 1 \
            or not isinstance(dest[0], SharedPtr):
        raise ValueError("dest must hold one SharedPtr slot")
    if id_string == b"id" and len(name_string) == 0:
        dest[0].release()
        out.code, out.subcode, out.state = 0, 0, None
        return out
    if not callable(host):
        raise ValueError("host must be callable")
    host(out, config_options, name_string, dest[0])
    return out


def _validate_buckets(buckets):
    _exact_list(buckets, "buckets")
    _exact_tables()
    if type(buckets) is not list:
        raise ValueError("buckets must be the exact bucket list")
    out = []
    for type_name, entries in buckets:
        if type(entries) is not list:
            raise ValueError("registry entries must be the exact list")
        checked = []
        for predicate, functor in entries:
            if not callable(predicate):
                raise ValueError("registry predicate must be callable")
            checked.append((predicate, functor))
        out.append((_bytes(type_name, "type name"), checked))
    return out


class Registry:
    """The registry the find 0x61c9d70 walks.

    buckets: a list of type nodes, in registry order (the binary
    walks them backwards). Each type node is (type_name, entries)
    where entries is a list of (predicate, functor) pairs.
    parent: the fallback registry, or None.
    """

    def __init__(self, buckets=None, parent=None):
        if parent is not None and not isinstance(parent, Registry):
            raise ValueError("parent must be a Registry or None")
        self.buckets = _validate_buckets([] if buckets is None else buckets)
        self.parent = parent


def find_registry(registry, key):
    """The registry find 0x61c9d70.

    Returns the create functor of the first entry whose predicate
    matches the key inside the "SliceTransform" type node, or None
    when nothing matches (the out std::function stays zeroed). If
    the local registry is exhausted, the find recurses into the
    parent registry. The binary switches to a hash lookup when a
    bucket holds more than HASH_THRESHOLD (0x14) entries; the
    observable result (first predicate match in the matched type
    node) is the same, so the model uses one scan.
    """
    _exact_tables()
    key = _bytes(key, "registry key")
    reg = registry
    seen = set()
    while reg is not None:
        if not isinstance(reg, Registry) or id(reg) in seen:
            raise ValueError("cyclic or malformed registry chain")
        seen.add(id(reg))
        for type_name, entries in reversed(_validate_buckets(reg.buckets)):
            if type_name != TYPE_NAME:
                continue
            for predicate, functor in entries:
                if predicate(key):
                    return functor
            return None
        reg = reg.parent
    return None


def create_host(out, config_options, name, dest, translator, registry,
                second_translator, error_status_builder=status_from_message):
    """The create-by-name host 0x61ca3d0.

    translator(cfg, name, dest_obj) -> (status, translated_name):
        the registry translator 0x609e510 (by contract).
    registry: the Registry the find 0x61c9d70 walks.
    second_translator(intermediate, cfg, obj, cur) -> Status:
        the second translator 0x609e2d0 (by contract).
    error_status_builder(code, msg1, msg2) -> Status: the
        two-slice Status builder 0x61cf670 (by contract).

    config_options is a dict; its "byte_1" field is the byte at
    config_options+1 the host reads in the Status normalization
    branch.
    """
    _exact_dict(config_options, "config_options")
    _exact_tables()
    # pthread_once over 0x6508928 runs the initializer 0x61ccfa0
    # before anything else; the model takes the registry as already
    # initialized.
    # Every slot/callback validates before the translator runs.
    if not isinstance(out, Status) or not isinstance(dest, SharedPtr):
        raise ValueError("out/dest must be Status/SharedPtr slots")
    if type(config_options) is not dict:
        raise ValueError("config_options must be the exact config dict")
    name = _bytes(name, "name")
    for callback in (translator, second_translator,
                     error_status_builder):
        if not callable(callback):
            raise ValueError("host callbacks must be callable")
    if not isinstance(registry, Registry):
        raise ValueError("registry must be a Registry")
    trans_status, translated = translator(config_options, name, dest.obj)
    if not isinstance(trans_status, Status):
        raise ValueError("translator must return a Status")
    if _exact(trans_status.code, "status code", 0xFF) != 0:
        return status_move(out, trans_status)
    translated = _bytes(translated, "translated name")
    if not translated:
        # Empty translated name: release the destination and return
        # an empty Status.
        dest.release()
        out.code, out.subcode, out.state = 0, 0, None
        return out
    functor = find_registry(registry, translated)
    intermediate = Status()
    if functor is None:
        # No registered factory: code 3 with the translated name.
        intermediate = error_status_builder(
            3, b"Could not load SliceTransform", translated)
        return _normalize(out, intermediate, config_options, dest,
                          second_translator)
    if not callable(functor):
        raise ValueError("registered factory must be callable")
    obj_slot = {"obj": None}
    detail = {"text": None}
    created = functor(translated, obj_slot, detail)
    if type(created) is not bool:
        raise ValueError("factory must return an exact bool")
    if not created:
        if detail["text"] is not None:
            detail["text"] = _bytes(detail["text"], "detail text")
        if detail["text"]:
            intermediate = error_status_builder(4, detail["text"], translated)
        else:
            intermediate = error_status_builder(
                4, b"Could not load SliceTransform", translated)
        return _normalize(out, intermediate, config_options, dest,
                          second_translator)
    if obj_slot["obj"] is None:
        intermediate = error_status_builder(
            4, b"Cannot make a shared SliceTransform from unguarded one ",
            translated)
        return _normalize(out, intermediate, config_options, dest,
                          second_translator)
    # Install: allocate a 0x18-byte control block with packed counts
    # 0x100000001 and the _Sp_counted_ptr<const SliceTransform*>
    # table, install {object, control} into dest, release the old
    # dest control, and write an empty Status.
    old = dest.control
    dest.obj = obj_slot["obj"]
    dest.control = CountedBase(use=1, weak=1, table=CONTROL_TABLE)
    if old is not None:
        old.release(True, lambda c: c._dispose())
    intermediate = Status()
    return _normalize(out, intermediate, config_options, dest,
                      second_translator)


def _normalize(out, intermediate, config_options, dest, second_translator):
    """The host's Status normalization branch (0x61ca7ae).

    Code 3 with config_options+1 set: reset to empty. Code 0:
    call the second translator, then move the result out. Any other
    code: move the intermediate Status out unchanged.
    """
    _exact_dict(config_options, "config_options")
    _exact_tables()
    if not isinstance(intermediate, Status):
        raise ValueError("intermediate must be a Status")
    code = _exact(intermediate.code, "status code", 0xFF)
    if code == 3:
        # Config byte +1 is read only on the code-3 arm.
        byte_1 = config_options.get("byte_1", 0)
        if type(byte_1) is bool:
            byte_1 = int(byte_1)
        if _exact(byte_1, "config byte +1", 0xFF):
            out.code, out.subcode, out.state = 0, 0, None
            return out
    if code == 0:
        if not callable(second_translator):
            raise ValueError("second translator must be callable")
        result = second_translator(intermediate, config_options, dest.obj,
                                   dest.obj)
        return status_move(out, result)
    return status_move(out, intermediate)


def default_init(registry):
    """The pthread_once initializer 0x61ccfa0.

    Builds an empty string, calls the registry-mutex getter
    0x61f8b60 and the register helper 0x61cbd50 (both by contract),
    which registers the default SliceTransform factory in the
    registry. The helper internals are open; the model records the
    registration as a default entry whose predicate always matches
    and whose factory creates a default object.
    """
    _exact_tables()
    def default_factory(name, obj_slot, detail):
        obj_slot["obj"] = "default-slice-transform"
        return True

    if not isinstance(registry, Registry):
        raise ValueError("registry must be a Registry")
    _validate_buckets(registry.buckets)
    node = None
    for type_name, entries in registry.buckets:
        if type_name == TYPE_NAME:
            node = entries
            break
    if node is None:
        node = []
        registry.buckets.append((TYPE_NAME, node))
    node.append((lambda key: True, default_factory))
    return TYPE_NAME
