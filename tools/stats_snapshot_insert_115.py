"""Model of node #115's stats-snapshot insert and its caller.

Reconstruction of the pipeline pinned by
research/work-items/RE-001-stats-snapshot-insert-115/ (RE-001):

  caller 0x5d4cc80 (builds the 0x70-byte snapshot node, two
  vtable types selected by the flag at source+0x4c9)
    -> type A: node_init 0x606c680 (locked lookup 0x5d52660)
    -> type B: insert 0x606ef50 (drives the source iterator,
       parses #-delimited keys, rebuilds the embedded map)
    -> owner vtable slot 7 (copies the node's header into the owner)

The node holds an embedded std::map<std::string, u64> at +0x28,
a flag byte at +0x60 and a back-pointer to the source at +0x68.
The insert replaces the node's map with a freshly built one; the
old tree is freed. The iterator behind the source object is
virtual, so the model takes its entries as (key view, value
view) pairs in iteration order and pins everything else from
the binary: the state-init bytes, the %010d seek format, the
delimited-key parse, the version-key skip, the decimal value
parse, the lower-bound duplicate rule (first occurrence wins),
the map-node layout and the three merge cases.

Status is the 16-byte layout pinned by PR #3202: code at +0x00
(u16), subcode at +0x02 (u32), message pointer at +0x08.
Code 4 is InvalidArgument. The only Status this work item
produces is the caller's "stats_iterator not preallocated."
"""

import functools

FORMAT_VERSION_KEY = b"__persistent_stats_format_version__"
COMPATIBLE_VERSION_KEY = b"__persistent_stats_compatible_version__"
SEEK_FORMAT = "%010d"
NOT_PREALLOCATED_MSG = "stats_iterator not preallocated."
DELIMITER = b"#"
MAX_U64 = (1 << 64) - 1
NODE_SIZE = 0x70
MAP_NODE_SIZE = 0x48
SSO_LIMIT = 15

INSERT_ADDR = 0x606EF50
CALLER_ADDR = 0x5D4CC80
WRAPPER_ADDR = 0x606F920
VTABLE_A = 0x64D2C28
VTABLE_B = 0x64D2C90
SLOTS_A = [0x606C5E0, 0x606C660, 0x606C180, 0x606C6B0,
           0x606C190, 0x606C170, 0x606C1A0, 0x606C1E0]
SLOTS_B = [0x606E250, 0x606E2D0, 0x606DDF0, 0x606F920,
           0x606DE00, 0x606C170, 0x606DE10, 0x606DE50]

OK = 0
INVALID_ARGUMENT = 4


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
    _exact_int(CALLER_ADDR, "caller addr", 1 << 512, -(1 << 512))
    _exact_bytes(COMPATIBLE_VERSION_KEY, "compatible version key")
    _exact_bytes(DELIMITER, "delimiter")
    _exact_bytes(FORMAT_VERSION_KEY, "format version key")
    _exact_int(INSERT_ADDR, "insert addr", 1 << 512, -(1 << 512))
    _exact_int(INVALID_ARGUMENT, "invalid argument", 1 << 512, -(1 << 512))
    _exact_int(MAP_NODE_SIZE, "map node size", 1 << 512, -(1 << 512))
    _exact_int(MAX_U64, "max u64", 1 << 512, -(1 << 512))
    _exact_int(NODE_SIZE, "node size", 1 << 512, -(1 << 512))
    _exact_str(NOT_PREALLOCATED_MSG, "not preallocated msg")
    _exact_int(OK, "ok", 1 << 512, -(1 << 512))
    _exact_str(SEEK_FORMAT, "seek format")
    _exact_list(SLOTS_A, "slots a")
    _exact_pinned(SLOTS_A, "slots a")
    _exact_list(SLOTS_B, "slots b")
    _exact_pinned(SLOTS_B, "slots b")
    _exact_int(SSO_LIMIT, "sso limit", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_A, "vtable a", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_B, "vtable b", 1 << 512, -(1 << 512))
    _exact_int(WRAPPER_ADDR, "wrapper addr", 1 << 512, -(1 << 512))
    _exact_dict(_SUFFIX_SHIFTS, " suffix shifts")
    _exact_pinned(_SUFFIX_SHIFTS, " suffix shifts")

def _qword(value):
    if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("value must be exact")
    # Bound/lower/upper are qwords (node +0x08/+0x10/+0x18); a
    # non-integer is left alone so comparisons behave as before.
    if isinstance(value, bool) or not isinstance(value, int):
        return value
    return value & MAX_U64


class Status:
    """The 16-byte Status: code, subcode, message (or None)."""

    def __init__(self, code=OK, subcode=0, message=None):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        _exact_int(subcode, "subcode", 1 << 512, -(1 << 512))
        if message is not None:
            _exact_str(message, "message")
        # Code/subcode are the bytes at +0x00/+0x01.
        for value in (code, subcode):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError("status code/subcode must be integers")
        self.code = code & 0xFF
        self.subcode = subcode & 0xFF
        self.message = message

    def ok(self):
        return self.code == OK

    def copy(self):
        return Status(self.code, self.subcode,
                      None if self.message is None else str(self.message))


def state_init_bytes():
    """The 0x90-byte struct 0x60b21f0 writes: all zero except
    +0x2c = 0x101, +0x78 = -1, +0x84 = 4, +0x88 = 0x100.
    Its second argument is never read."""
    _exact_tables()
    buf = bytearray(0x90)
    buf[0x2C:0x34] = (0x101).to_bytes(8, "little")
    buf[0x78:0x80] = MAX_U64.to_bytes(8, "little")
    buf[0x84:0x88] = (4).to_bytes(4, "little")
    buf[0x88:0x8A] = (0x100).to_bytes(2, "little")
    return bytes(buf)


def format_seek_bound(node_count, bound):
    """Return the ten characters preceding the seek buffer's NUL."""
    _exact_int(node_count, "node_count", 1 << 512, -(1 << 512))
    _exact_int(bound, "bound", 1 << 512, -(1 << 512))
    # 0x606eff0 selects the larger unsigned qword. The %010d conversion
    # uses its signed low dword. The 11-byte buffer includes the NUL.
    chosen = max(_qword(node_count), _qword(bound))
    signed = ((chosen + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)
    return (SEEK_FORMAT % signed).encode("ascii")[:10]


def compare_keys(a, b):
    """0x5d498c0: memcmp on the common prefix, else the length
    difference clamped to the int32 range."""
    if type(a) not in (bytes, bytearray, memoryview):
        raise ValueError("a must be an exact bytes-like buffer")
    if type(b) not in (bytes, bytearray, memoryview):
        raise ValueError("b must be an exact bytes-like buffer")
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return a[i] - b[i]
    diff = len(a) - len(b)
    if diff > 0x7FFFFFFF:
        return 0x7FFFFFFF
    if diff < -0x80000000:
        return -0x80000000
    return diff


_SUFFIX_SHIFTS = {ord("K"): 10, ord("M"): 20, ord("G"): 30, ord("T"): 40,
                  ord("k"): 10, ord("m"): 20, ord("g"): 30, ord("t"): 40}


def parse_decimal(text):
    """0x61d1540: decimal parser built on strtoull. Leading
    whitespace is skipped, an optional + or - sign applies (a
    leading - wraps modulo 2**64), then digits are consumed. The
    single character right after the digits may be a suffix
    letter (K/M/G/T, case-insensitive) shifting left by
    10/20/30/40 with bits shifted out lost; anything else, and
    anything after the suffix, is ignored. No digits at all
    raises ValueError (invalid_argument); a strtoull overflow
    raises OverflowError (out_of_range)."""
    if type(text) not in (str, bytes):
        raise ValueError("text must be exact text or bytes")
    if isinstance(text, bytes):
        text = text.decode("latin-1")
    i = 0
    while i < len(text) and text[i] in " \t\n\v\f\r":
        i += 1
    negative = False
    if i < len(text) and text[i] in "+-":
        negative = text[i] == "-"
        i += 1
    start = i
    while i < len(text) and text[i].isdigit():
        i += 1
    if i == start:
        raise ValueError("invalid_argument: no digits in %r" % text)
    value = int(text[start:i])
    if value > MAX_U64:
        raise OverflowError("out_of_range: %r" % text)
    if i < len(text):
        shift = _SUFFIX_SHIFTS.get(ord(text[i]))
        if shift is not None:
            value = (value << shift) & MAX_U64
    if negative:
        value = (-value) & MAX_U64
    return value


def parse_delimited_key(text, bound):
    """0x606eb60: parse a #-delimited versioned key. Returns
    (sequence, key). No '#' -> (2**64-1, b''). The prefix before
    the first '#' is decimal-parsed; a parsed value below the
    bound (unsigned) -> (2**64-1, b''). Otherwise the sequence
    is the parsed value and the key is the suffix after '#'
    (empty when '#' is the last byte)."""
    if type(text) not in (str, bytes):
        raise ValueError("text must be exact text or bytes")
    _exact_int(bound, "bound", 1 << 512, -(1 << 512))
    if isinstance(text, str):
        text = text.encode("latin-1")
    pos = text.find(DELIMITER)
    if pos < 0:
        return MAX_U64, b""
    sequence = parse_decimal(text[:pos])
    if sequence < _qword(bound):
        return MAX_U64, b""
    return sequence, text[pos + 1:]


class MapNode:
    """One 0x48-byte map entry: key string at +0x20 (SSO inline
    at +0x30 when len <= 15, heap otherwise, NUL at +0x30+len),
    value u64 at +0x40."""

    def __init__(self, key, value):
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact bytes-like buffer")
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        self.key = bytes(key)
        self.value = value & MAX_U64
        self.heap = len(self.key) > SSO_LIMIT

    def __repr__(self):
        return "MapNode(key=%r, value=%d, heap=%s)" % (
            self.key, self.value, self.heap)


class SnapshotNode:
    """The 0x70-byte snapshot node. `fields` holds the scalar
    slots; `entries` is the embedded map (key bytes -> value),
    kept in first-insertion order for the model and compared
    with compare_keys wherever order matters."""

    def __init__(self, node_type, source, lower, upper):
        _exact_str(node_type, "node_type")
        if source is not None and type(source) in (str, bytes, bytearray, list, tuple, set, frozenset, int, float, bool):
            raise ValueError("source must be an exact source")
        _exact_int(lower, "lower", 1 << 512, -(1 << 512))
        _exact_int(upper, "upper", 1 << 512, -(1 << 512))
        self.node_type = node_type  # "A" or "B"
        self.source = source
        self.fields = {
            "bound": 0,          # +0x08
            "lower": _qword(lower),   # +0x10
            "upper": _qword(upper),   # +0x18
            "payload": None,     # +0x20 (fresh-allocation contents)
            "header_u32": 0,     # +0x50
            "header_u16": 0,     # +0x54
            "header_ptr": None,  # +0x58
            "flag": 1,           # +0x60
        }
        self.entries = {}
        self.released = False

    @property
    def vtable(self):
        return VTABLE_A if self.node_type == "A" else VTABLE_B

    @property
    def flag(self):
        return self.fields["flag"]

    def slot2_flag(self):
        return self.fields["flag"]

    def slot4_bound(self):
        return self.fields["bound"]

    def slot5(self):
        return -1

    def slot6_payload_ptr(self):
        return "node+0x20"

    def delete(self):
        """Slot 0 destructor: free +0x58, free every map entry."""
        self.fields["header_ptr"] = None
        self.entries = {}
        self.released = True

    def deleting_delete(self):
        self.delete()

    def slot7_copy_header(self, owner):
        """Slot 7: copy the node's header into the owner."""
        _exact_dict(owner, "owner")
        # Header fields are a dword at +0x50 and a word at +0x54.
        owner["header_u32"] = self.fields["header_u32"] & 0xFFFFFFFF
        owner["header_u16"] = self.fields["header_u16"] & 0xFFFF
        owner["header_ptr"] = (None if self.fields["header_ptr"] is None
                               else str(self.fields["header_ptr"]))
        return owner


def node_init(node, lower, upper, source_tree):
    """0x606c680 + 0x5d52660: the flag-0 (type A) fill. Looks up
    the first tree node with key in [lower, upper); on a hit
    writes the key into node+0x08 and deep-copies that node's
    map into node+0x20's map slot, returning 1; on a miss
    returns 0 and writes nothing. `source_tree` is a sorted
    list of (key, map-dict) pairs. Sets node+0x60 to the result."""
    _exact_obj(node, "node")
    _exact_int(lower, "lower", 1 << 512, -(1 << 512))
    _exact_int(upper, "upper", 1 << 512, -(1 << 512))
    if type(source_tree) not in (list, tuple):
        raise ValueError("source_tree must be an exact list or tuple")
    found_key, found_map = locked_lookup(source_tree, lower, upper)
    if found_key is None:
        node.fields["flag"] = 0
        return 0
    node.fields["bound"] = found_key
    node.fields["payload"] = dict(found_map)
    node.fields["flag"] = 1
    return 1


def locked_lookup(tree, lower, upper):
    """0x5d52660: first tree node with key in [lower, upper).
    Returns (key, map) on a hit, (None, None) on a miss."""
    if type(tree) not in (list, tuple):
        raise ValueError("tree must be an exact list or tuple")
    _exact_int(lower, "lower", 1 << 512, -(1 << 512))
    _exact_int(upper, "upper", 1 << 512, -(1 << 512))
    lower, upper = _qword(lower), _qword(upper)
    for key, entries in tree:
        # 0x5d5271d..0x5d52738 reuse the compared qword for the store.
        key = _qword(key)
        if lower <= key < upper:
            return key, dict(entries)
    return None, None


def map_copy(dst, src):
    """0x5d4e140: deep-copy the src map into dst (old dst tree
    cleared first)."""
    _exact_dict(dst, "dst")
    _exact_dict(src, "src")
    dst.clear()
    dst.update(dict(src))


def lower_bound_position(entries, key):
    """0x5d6c600: returns (parent_key, insert_pos) where
    insert_pos is None when the key already exists, the string
    'header' when it sorts after every entry, else the first
    entry key >= the new key."""
    if type(entries) not in (list, tuple):
        raise ValueError("entries must be an exact list or tuple")
    if type(key) not in (bytes, bytearray, memoryview):
        raise ValueError("key must be an exact bytes-like buffer")
    ordered = sorted(entries, key=functools.cmp_to_key(compare_keys))
    for existing in ordered:
        if compare_keys(key, existing) == 0:
            return existing, None
        if compare_keys(key, existing) < 0:
            return existing, existing
    return None, "header"


def insert(node, bound, upper, source_bound, entries):
    """0x606ef50: rebuild the node's map from the iterator's
    entries. `entries` is the iterator's (key view, value view)
    pairs in iteration order; `source_bound` is *(source+0xac0).
    Returns the node. The state struct, the seek key and the
    produce call are recorded, not executed (the iterator is
    virtual)."""
    _exact_obj(node, "node")
    _exact_int(bound, "bound", 1 << 512, -(1 << 512))
    _exact_int(upper, "upper", 1 << 512, -(1 << 512))
    if type(source_bound) is bool or type(source_bound) is float or (isinstance(source_bound, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(source_bound) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("source_bound must be exact")
    if type(entries) not in (list, tuple):
        raise ValueError("entries must be an exact list or tuple")
    _exact_tables()
    if node.source is None:
        node.fields["flag"] = 0
        return node
    _state = state_init_bytes()
    _seek = format_seek_bound(node.fields["bound"], bound)
    _produced = (node.source, _state, source_bound)
    if not entries:
        node.fields["flag"] = 0
        node.released = True
        return node
    first_key, _first_value = entries[0]
    first_seq, _first_suffix = parse_delimited_key(first_key, bound)
    node.fields["bound"] = first_seq
    if first_seq > _qword(upper):
        node.fields["flag"] = 0
        node.released = True
        return node
    node.fields["flag"] = 1
    local = {}
    for key_view, value_view in entries:
        _seq, suffix = parse_delimited_key(key_view, bound)
        if suffix == FORMAT_VERSION_KEY and len(suffix) == 35:
            continue
        sequence = parse_decimal(value_view)
        _parent, pos = lower_bound_position(list(local), suffix)
        if pos is None:
            continue
        local[suffix] = sequence
    node.entries = local
    node.released = True
    return node


def wrapper_refresh(node, source_bound, entries):
    """Type B slot 3 (0x606f920): insert(node, 1+*(node+0x8),
    *(node+0x18))."""
    _exact_obj(node, "node")
    if type(source_bound) is bool or type(source_bound) is float or (isinstance(source_bound, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(source_bound) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("source_bound must be exact")
    if type(entries) not in (list, tuple):
        raise ValueError("entries must be an exact list or tuple")
    # 1 + *(node+0x8) wraps at qword width.
    return insert(node, (1 + _qword(node.fields["bound"])) & MAX_U64,
                  node.fields["upper"], source_bound, entries)


def slot3_a_refresh(node, lower, upper, source_tree):
    """Type A slot 3 (0x606c6b0): node_init(node, 1+*(node+0x8),
    *(node+0x18))."""
    _exact_obj(node, "node")
    if type(lower) is bool or type(lower) is float or (isinstance(lower, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(lower) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("lower must be exact")
    if type(upper) is bool or type(upper) is float or (isinstance(upper, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(upper) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("upper must be exact")
    if type(source_tree) not in (list, tuple):
        raise ValueError("source_tree must be an exact list or tuple")
    return node_init(node, (1 + _qword(node.fields["bound"])) & MAX_U64,
                     node.fields["upper"], source_tree)


def caller_build(owner, source, lower, upper, slot, source_tree=None,
                 source_bound=0, entries=None):
    """0x5d4cc80: build the snapshot node and hand it off.
    `source` is None when the source object is absent; `slot`
    is a dict with a 'node' key (the snapshot slot, r8). When
    the slot itself is None the InvalidArgument Status is
    returned. Returns (status, node_or_None)."""
    _exact_dict(owner, "owner")
    if source is not None:
        _exact_dict(source, "source")
    _exact_int(lower, "lower", 1 << 512, -(1 << 512))
    _exact_int(upper, "upper", 1 << 512, -(1 << 512))
    if slot is not None:
        _exact_dict(slot, "slot")
    if source_tree is not None:
        if type(source_tree) not in (list, tuple):
            raise ValueError("source_tree must be an exact list or tuple")
    if type(source_bound) is bool or type(source_bound) is float or (isinstance(source_bound, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(source_bound) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("source_bound must be exact")
    if entries is not None:
        if type(entries) not in (list, tuple):
            raise ValueError("entries must be an exact list or tuple")
    _exact_tables()
    if slot is None:
        return Status(INVALID_ARGUMENT, 0, NOT_PREALLOCATED_MSG), None
    flag_nonzero = bool(source.get("flag_4c9", 0)) if source else False
    node_type = "B" if flag_nonzero else "A"
    node = SnapshotNode(node_type, source, lower, upper)
    if not flag_nonzero:
        node_init(node, lower, upper, source_tree or [])
    else:
        insert(node, lower, upper, source_bound, entries or [])
    old = slot.get("node")
    slot["node"] = node
    if old is not None:
        old.deleting_delete()
    node.slot7_copy_header(owner)
    return Status(), node
