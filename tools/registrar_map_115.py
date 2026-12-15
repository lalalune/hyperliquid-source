"""Python model of node #115's ObjectRegistry registrar map lifecycle.

Pinned by research/work-items/RE-001-registrar-map-115 (RE-001):
the static init 0x620b470, the string-install helper 0x5f204e0, the
registrar unordered_map at 0x6509540, its 0x50-byte nodes, the map
destructor 0x620a500, and the ObjectRegistry ctor replay loop 0x61f91b0
(re-shipped from #4015).

The model is a small explicit-memory simulation: flat address-keyed
fields plus an allocation log, so tests can assert the exact operation
sequence the binary performs.
"""

# --- pinned constants (see records.json) -----------------------------------

MAP_ADDR = 0x6509540
MAP_SIZE = 0x38
NODE_SIZE = 0x50

# _Hashtable field offsets within the map object.
MAP_BUCKETS = 0x00
MAP_BUCKET_COUNT = 0x08
MAP_BEFORE_BEGIN = 0x10
MAP_ELEMENT_COUNT = 0x18
MAP_MAX_LOAD_FACTOR = 0x20
MAP_NEXT_RESIZE = 0x28
MAP_SINGLE_BUCKET = 0x30

# _Hash_node field offsets within a node.
NODE_NXT = 0x00
NODE_KEY = 0x08        # std::string: ptr +0x08, length +0x10, capacity/SSO +0x18
NODE_VALUE = 0x28      # std::function: functor +0x28, manager +0x38, invoker +0x40
NODE_HASH = 0x48        # cached hash-code slot (layout inference)

# std::string field offsets within a string object.
STR_PTR = 0x00
STR_LEN = 0x08
STR_CAP = 0x10          # capacity; overlaps the SSO buffer start

# std::function field offsets within a function object.
FN_FUNCTOR = 0x00
FN_MANAGER = 0x10
FN_INVOKER = 0x18

SSO_LIMIT = 15
MAX_LOAD_FACTOR = 1.0
MAX_LOAD_FACTOR_BITS = 0x3F800000

STATIC_INIT_FDE = (0x620B470, 0x620B57D)
STRING_ASSIGN_FDE = (0x5F204E0, 0x5F205C3)
MAP_DTOR_FDE = (0x620A500, 0x620A5BD)
CTOR_FDE = (0x61F91B0, 0x61F9277)

# The three build-info literals installed by the static init.
BUILD_SHA = "6a436150417120a3f9732d65a2a5c2b8d19b60fc"
BUILD_TAG = "rocksdb_build_git_tag:v8.1.1"
BUILD_DATE = "rocksdb_build_date:2023-04-06 16:38:52"
NULL_CTOR_MESSAGE = "basic_string: construction from null is not valid"

# Census constants (reproduced by census.py).
MAP_LEA_SITES = (0x61F9234, 0x620B516)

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
    _exact_str(BUILD_DATE, "build date")
    _exact_str(BUILD_SHA, "build sha")
    _exact_str(BUILD_TAG, "build tag")
    _exact_int(CTOR_CALLER, "ctor caller", 1 << 512, -(1 << 512))
    _exact_tuple(CTOR_FDE, "ctor fde")
    _exact_pinned(CTOR_FDE, "ctor fde")
    _exact_int(FN_FUNCTOR, "fn functor", 1 << 512, -(1 << 512))
    _exact_int(FN_INVOKER, "fn invoker", 1 << 512, -(1 << 512))
    _exact_int(FN_MANAGER, "fn manager", 1 << 512, -(1 << 512))
    _exact_tuple(GETTER_CALLERS, "getter callers")
    _exact_pinned(GETTER_CALLERS, "getter callers")
    _exact_int(MAP_ADDR, "map addr", 1 << 512, -(1 << 512))
    _exact_int(MAP_BEFORE_BEGIN, "map before begin", 1 << 512, -(1 << 512))
    _exact_int(MAP_BUCKETS, "map buckets", 1 << 512, -(1 << 512))
    _exact_int(MAP_BUCKET_COUNT, "map bucket count", 1 << 512, -(1 << 512))
    _exact_tuple(MAP_DTOR_FDE, "map dtor fde")
    _exact_pinned(MAP_DTOR_FDE, "map dtor fde")
    _exact_int(MAP_ELEMENT_COUNT, "map element count", 1 << 512, -(1 << 512))
    _exact_tuple(MAP_LEA_SITES, "map lea sites")
    _exact_pinned(MAP_LEA_SITES, "map lea sites")
    _exact_int(MAP_MAX_LOAD_FACTOR, "map max load factor", 1 << 512, -(1 << 512))
    _exact_int(MAP_NEXT_RESIZE, "map next resize", 1 << 512, -(1 << 512))
    _exact_int(MAP_SINGLE_BUCKET, "map single bucket", 1 << 512, -(1 << 512))
    _exact_int(MAP_SIZE, "map size", 1 << 512, -(1 << 512))
    _exact_float(MAX_LOAD_FACTOR, "max load factor")
    _exact_int(MAX_LOAD_FACTOR_BITS, "max load factor bits", 1 << 512, -(1 << 512))
    _exact_int(NODE_HASH, "node hash", 1 << 512, -(1 << 512))
    _exact_int(NODE_KEY, "node key", 1 << 512, -(1 << 512))
    _exact_int(NODE_NXT, "node nxt", 1 << 512, -(1 << 512))
    _exact_int(NODE_SIZE, "node size", 1 << 512, -(1 << 512))
    _exact_int(NODE_VALUE, "node value", 1 << 512, -(1 << 512))
    _exact_str(NULL_CTOR_MESSAGE, "null ctor message")
    _exact_int(SSO_LIMIT, "sso limit", 1 << 512, -(1 << 512))
    _exact_tuple(STATIC_INIT_FDE, "static init fde")
    _exact_pinned(STATIC_INIT_FDE, "static init fde")
    _exact_tuple(STRING_ASSIGN_FDE, "string assign fde")
    _exact_pinned(STRING_ASSIGN_FDE, "string assign fde")
    _exact_int(STRING_HELPER_CALLS, "string helper calls", 1 << 512, -(1 << 512))
    _exact_int(STR_CAP, "str cap", 1 << 512, -(1 << 512))
    _exact_int(STR_LEN, "str len", 1 << 512, -(1 << 512))
    _exact_int(STR_PTR, "str ptr", 1 << 512, -(1 << 512))

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _addr(value, name="address"):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    return _exact(value, name)


def _size(value, name="size"):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int or value < 0:
        raise ValueError("%s must be an exact count" % name)
    return value

STRING_HELPER_CALLS = 12
GETTER_CALLERS = (0x5FF88FC, 0x61F9420, 0x6206A3D)
CTOR_CALLER = 0x61F9380


class LogicError(Exception):
    """std::logic_error raised by the string helper on a null input."""


class Memory:
    """Flat address-keyed fields plus allocation tracking and an ops log."""

    def __init__(self):
        self.fields = {}
        self.blobs = {}
        self.cells = {}
        self.next_addr = 0x1000000
        self.ops = []

    def alloc(self, size):
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        size = _size(size, "allocation size")
        addr = _addr(self.next_addr, "next address")
        if addr in self.cells:
            raise ValueError("allocation collides with a live cell")
        # The bump pointer wraps at qword width like the address.
        self.next_addr = (addr + size) & ((1 << 64) - 1)
        self.cells[addr] = size
        self.ops.append(("alloc", addr, size))
        return addr

    def free(self, addr, size):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        addr = _addr(addr)
        size = _size(size, "free size")
        if addr not in self.cells:
            raise AssertionError("free of unknown address %#x" % addr)
        if self.cells[addr] != size:
            raise AssertionError(
                "free size mismatch at %#x: got %d, expected %d"
                % (addr, size, self.cells[addr]))
        del self.cells[addr]
        self.ops.append(("free", addr, size))

    def put(self, addr, off, value):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(off, "off", 1 << 512, -(1 << 512))
        if isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("value must be exact")
        # Address arithmetic wraps at qword width: a field at
        # 2^64-8 + 8 is the field at 0.
        self.fields[(_addr(addr) + _size(off, "offset"))
                    & ((1 << 64) - 1)] = value

    def get(self, addr, off, default=None):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(off, "off", 1 << 512, -(1 << 512))
        if default is not None:
            if type(default) is bool or type(default) is float or (isinstance(default, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(default) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("default must be exact")
        return self.fields.get(
            (_addr(addr) + _size(off, "offset"))
            & ((1 << 64) - 1), default)


class StdString:
    """A libstdc++ std::string: ptr/len/capacity over the explicit heap."""

    def __init__(self, mem, addr):
        _exact_obj(mem, "mem")
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        self.mem = mem
        self.addr = _addr(addr, "string address")

    def _set_fields(self, ptr, length, capacity):
        _exact_int(ptr, "ptr", 1 << 512, -(1 << 512))
        _exact_int(length, "length", 1 << 512, -(1 << 512))
        if type(capacity) is bool or type(capacity) is float or (isinstance(capacity, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(capacity) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("capacity must be exact")
        ptr = _addr(ptr, "string pointer")
        length = _size(length, "string length")
        capacity = _size(capacity, "string capacity")
        self.mem.put(self.addr, STR_PTR, ptr)
        self.mem.put(self.addr, STR_LEN, length)
        self.mem.put(self.addr, STR_CAP, capacity)

    @property
    def ptr(self):
        value = self.mem.get(self.addr, STR_PTR)
        return None if value is None else _addr(value, "string pointer")

    @property
    def length(self):
        value = self.mem.get(self.addr, STR_LEN)
        return None if value is None else _size(value,
                                                "string length")

    @property
    def capacity(self):
        value = self.mem.get(self.addr, STR_CAP)
        return None if value is None else _size(value,
                                                "string capacity")

    @property
    def sso_buffer(self):
        return (self.addr + STR_CAP) & ((1 << 64) - 1)

    def is_local(self):
        return self.ptr == self.sso_buffer

    def value(self):
        if self.is_local():
            return self.mem.blobs.get(self.sso_buffer, "")
        return self.mem.blobs.get(self.ptr, "")[:self.length]


def string_assign(mem, obj_addr, cstr):
    """The helper 0x5f204e0: install a const char* into a std::string.

    Returns the StdString. Raises LogicError on a null input, exactly as
    the binary's __throw_logic_error arm does.
    """
    _exact_obj(mem, "mem")
    _exact_int(obj_addr, "obj_addr", 1 << 512, -(1 << 512))
    if cstr is not None:
        _exact_str(cstr, "cstr")
    if cstr is not None and type(cstr) is not str:
        raise ValueError("cstr must be exact text or None")
    obj_addr = _addr(obj_addr, "string address")
    s = StdString(mem, obj_addr)
    # The helper writes the SSO-buffer address into the data pointer first.
    s._set_fields(s.sso_buffer, 0, 0)
    if cstr is None:
        raise LogicError(NULL_CTOR_MESSAGE)
    n = len(cstr)
    if n <= SSO_LIMIT:
        # SSO path: copy into the inline buffer, NUL-terminate.
        mem.blobs[s.sso_buffer] = cstr
        s._set_fields(s.sso_buffer, n, n)
        mem.ops.append(("string_sso", obj_addr, n))
    else:
        # Heap path: _M_create(n, 0), then memcpy.
        buf = mem.alloc(n + 1)
        mem.blobs[buf] = cstr
        s._set_fields(buf, n, n)
        mem.ops.append(("string_heap", obj_addr, n))
    return s


def string_dispose(mem, obj_addr):
    """std::string::_M_dispose as used by the map destructor.

    Frees the heap buffer iff the data pointer is not the SSO buffer,
    with the sized delete (capacity + 1).
    """
    _exact_obj(mem, "mem")
    _exact_int(obj_addr, "obj_addr", 1 << 512, -(1 << 512))
    s = StdString(mem, obj_addr)
    if not s.is_local():
        mem.free(s.ptr, s.capacity + 1)


class StdFunction:
    """A libstdc++ std::function: functor/manager/invoker triple."""

    def __init__(self, mem, addr, manager=None):
        _exact_obj(mem, "mem")
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        if type(manager) is bool or type(manager) is float or (isinstance(manager, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(manager) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("manager must be exact")
        self.mem = mem
        self.addr = _addr(addr, "function address")
        mem.put(self.addr, FN_MANAGER, manager)

    @property
    def manager(self):
        return self.mem.get(self.addr, FN_MANAGER)


class RegistrarNode:
    """One 0x50-byte _Hash_node: nxt, key string, creator function, hash."""

    def __init__(self, mem, addr, name, manager):
        _exact_obj(mem, "mem")
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        if name is not None:
            _exact_str(name, "name")
        if type(manager) is bool or type(manager) is float or (isinstance(manager, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(manager) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("manager must be exact")
        self.mem = mem
        self.addr = _addr(addr, "node address")
        mem.put(self.addr, NODE_NXT, None)
        mem.put(self.addr, NODE_HASH, None)
        string_assign(mem, self.addr + NODE_KEY, name)
        self.creator = StdFunction(mem, self.addr + NODE_VALUE,
                                   manager=manager)

    @property
    def key(self):
        return StdString(self.mem, self.addr + NODE_KEY)

    @property
    def nxt(self):
        if value is not None:
            _exact_int(value, "value", 1 << 512, -(1 << 512))
        return self.mem.get(self.addr, NODE_NXT)

    @nxt.setter
    def nxt(self, value):
        if value is not None:
            _exact_int(value, "value", 1 << 512, -(1 << 512))
        self.mem.put(self.addr, NODE_NXT,
                     None if value is None else _addr(value, "next"))


class RegistrarMap:
    """The std::unordered_map at 0x6509540 (0x38 bytes)."""

    def __init__(self, mem, addr=MAP_ADDR):
        _exact_obj(mem, "mem")
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        self.mem = mem
        self.addr = _addr(addr, "map address")

    def _set(self, off, value):
        _exact_int(off, "off", 1 << 512, -(1 << 512))
        if isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("value must be exact")
        self.mem.put(self.addr, off, value)

    def _get(self, off, default=None):
        _exact_int(off, "off", 1 << 512, -(1 << 512))
        if type(default) is bool or type(default) is float or (isinstance(default, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(default) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("default must be exact")
        return self.mem.get(self.addr, off, default)

    @property
    def buckets(self):
        return self._get(MAP_BUCKETS)

    @property
    def bucket_count(self):
        return self._get(MAP_BUCKET_COUNT)

    @property
    def before_begin(self):
        return self._get(MAP_BEFORE_BEGIN)

    @property
    def element_count(self):
        return self._get(MAP_ELEMENT_COUNT)

    @property
    def max_load_factor(self):
        return self._get(MAP_MAX_LOAD_FACTOR)

    @property
    def next_resize(self):
        return self._get(MAP_NEXT_RESIZE)

    @property
    def single_bucket(self):
        return (self.addr + MAP_SINGLE_BUCKET) & ((1 << 64) - 1)

    def is_empty_state(self):
        """The exact empty-state invariant the static init establishes."""
        return (
            self.buckets == self.single_bucket
            and type(self.bucket_count) is int
            and self.bucket_count == 1
            and self.before_begin is None
            and type(self.element_count) is int
            and self.element_count == 0
            and self.max_load_factor == MAX_LOAD_FACTOR
            and type(self.next_resize) is int
            and self.next_resize == 0
            and self._get(MAP_SINGLE_BUCKET) is None
        )

    def chain(self):
        """Node addresses in _M_before_begin chain order."""
        out = []
        seen = set()
        node = self.before_begin
        while node is not None:
            node = _addr(node, "node address")
            if node in seen:
                raise ValueError("cyclic registrar chain")
            seen.add(node)
            out.append(node)
            node = self.mem.get(node, NODE_NXT)
        return out


def static_init(mem):
    """The static init 0x620b470: build-info strings + map init + atexit.

    Returns (registrar_map, build_strings, atexit_registrations) where the
    registrations are (function, argument) pairs in registration order.
    """
    _exact_obj(mem, "mem")
    strings = {}
    for addr, literal in ((0x65095C0, BUILD_SHA),
                          (0x65095A0, BUILD_TAG),
                          (0x6509580, BUILD_DATE)):
        strings[addr] = string_assign(mem, addr, literal)
    reg = RegistrarMap(mem)
    # In-place _Hashtable empty-state initialization (0x620b516..0x620b54e).
    reg._set(MAP_BUCKETS, reg.single_bucket)
    reg._set(MAP_BUCKET_COUNT, 1)
    reg._set(MAP_BEFORE_BEGIN, None)
    reg._set(MAP_ELEMENT_COUNT, 0)
    reg._set(MAP_MAX_LOAD_FACTOR, MAX_LOAD_FACTOR)
    reg._set(MAP_NEXT_RESIZE, 0)
    reg._set(MAP_SINGLE_BUCKET, None)
    # __cxa_atexit registrations, in order (the map's is the tail jmp).
    atexit = [
        ("std::string::~basic_string", 0x65095C0),
        ("std::string::~basic_string", 0x65095A0),
        ("std::string::~basic_string", 0x6509580),
        ("registrar_map_destructor", MAP_ADDR),
    ]
    return reg, strings, atexit


def ctor_replay(reg, add_library):
    """The ObjectRegistry ctor replay loop 0x61f91b0..0x61f9277.

    Walks the map's node chain and calls add_library(name, creator)
    per node, in chain order. Returns the list of (name, creator) pairs
    visited. On this target the map is empty, so the list is empty.
    """
    _exact_obj(reg, "reg")
    _exact_callable(add_library, "add_library")
    visited = []
    node = reg.before_begin
    while node is not None:
        name = StdString(reg.mem, node + NODE_KEY).value()
        creator = reg.mem.get(node + NODE_VALUE, FN_MANAGER)
        visited.append((name, creator))
        add_library(name, creator)
        node = reg.mem.get(node, NODE_NXT)
    return visited


def map_destroy(mem, reg):
    """The registrar-map destructor 0x620a500..0x620a5bd.

    Destroys every node in chain order (manager op 3, key-string
    dispose, sized free 0x50), then tears down the bucket array.
    Returns the list of (name, manager_called) pairs in destroy order.
    """
    _exact_obj(mem, "mem")
    _exact_obj(reg, "reg")
    # Validate bucket fields and walk the whole chain before
    # destroying any node: a cyclic chain, a non-callable
    # manager, or a bad string/cell refuses atomically, with no
    # manager called and nothing freed.
    count = _size(reg.bucket_count, "bucket count")
    buckets = _addr(reg.buckets, "buckets")
    plan = []
    for node in reg.chain():
        manager = mem.get(node + NODE_VALUE, FN_MANAGER)
        if manager is not None and not callable(manager):
            raise ValueError("node manager must be callable or None")
        key = StdString(mem, node + NODE_KEY)
        name = key.value()
        if not key.is_local():
            if key.ptr is None or key.capacity is None \
                    or mem.cells.get(key.ptr) != key.capacity + 1:
                raise ValueError("key string heap cell is inconsistent")
        if mem.cells.get(node) != NODE_SIZE:
            raise ValueError("node cell is inconsistent")
        plan.append((node, manager, name))
    if buckets != reg.single_bucket \
            and mem.cells.get(buckets) != count * 8:
        raise ValueError("bucket array cell is inconsistent")
    destroyed = []
    for node, manager, name in plan:
        called = False
        if manager is not None:
            manager(node + NODE_VALUE, node + NODE_VALUE, 3)
            called = True
        string_dispose(mem, node + NODE_KEY)
        mem.free(node, NODE_SIZE)
        destroyed.append((name, called))
    # Bucket teardown: memset(buckets, 0, count * 8), zero the counters,
    # and free the bucket array unless it is the inline single bucket.
    mem.ops.append(("memset", buckets, count * 8))
    reg._set(MAP_ELEMENT_COUNT, 0)
    reg._set(MAP_BEFORE_BEGIN, None)
    if buckets != reg.single_bucket:
        mem.free(buckets, count * 8)
    return destroyed
