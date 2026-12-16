"""Python model of node #115's SystemClock registry factory dispatch (RE-001).

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

Models the SystemClock factory dispatch 0x5fd4080 and its name lookup
0x5fd3d00 -- the same template as #4428's BlockCipher dispatch 0x5ff9fe0,
instantiated for the "SystemClock" factory type. Evidence lives in
research/work-items/RE-001-system-clock-dispatch-115/.

Call chain (from the dispatcher 0x5fd46c0, the sole caller of the
dispatch at 0x5fd4aa3):

    dispatcher(out, opts, name, clock_slot)
      -> dispatch(out, registry, name, clock_slot)   [0x5fd4080]
        -> lookup(record, registry, name)             [0x5fd3d00]
        -> factory(record, name, &slot, &string)      [record+0x18]

The registered SystemClock creators are NOT pinned: the only binary lead
is the registrar 0x5fd20d0, which builds "TimeEmulatedSystemClock" and
"SystemClock" and calls the register helper 0x5fd1da0. The test fixture
below uses an exact-match "TimeEmulatedSystemClock" creator to exercise
the dispatch; it is a fixture, not a pinned creator.
"""

# Status codes (rocksdb Status::Code), as observed at the 0x61cf670 calls.
K_OK = 0
K_NOT_FOUND = 1
K_CORRUPTION = 2
K_NOT_SUPPORTED = 3
K_INVALID_ARGUMENT = 4

# The pinned routines.
DISPATCH = 0x5FD4080       # registry factory dispatch (SystemClock)
LOOKUP = 0x5FD3D00         # name lookup (SystemClock)
DISPATCHER = 0x5FD46C0      # registry dispatcher, sole caller of DISPATCH
WRAPPER = 0x5FD4C30        # dispatcher wrapper, calls DISPATCHER at 0x5fd4c60
MAP_FIND = 0x5FD2980        # map lookup helper (cited, not pinned)
STATUS_CTOR = 0x61CF670     # Status ctor (code, subcode, msg1, msg2, severity)
STATUS_MOVE_ASSIGN = 0x5FCDF70
RELEASE = 0x5D350C0         # shared_ptr control-block release
STR_CTOR = 0x5FCD890        # std::string ctor from a C string
REGISTRAR = 0x5FD20D0       # TimeEmulatedSystemClock registration (cited)
REGISTER_HELPER = 0x5FD1DA0  # registry register helper (cited)
COUNTS_QWORD = 0x100000001  # (use, weak) == (1, 1), literal at 0x459b20

# Map key the lookup queries (0x5fd2980 argument).
TYPE_SYSTEM_CLOCK = "SystemClock"  # 11 chars, SSO

# Error-message literals (all in .rodata, NUL-terminated).
MSG_SHARED_PREFIX = "Cannot make a shared "      # 0x4487c0, 21 chars
MSG_UNGUARDED_SUFFIX = " from unguarded one "    # 0x432138, 20 chars
MSG_LOAD_PREFIX = "Could not load "              # 0x439466, 15 chars

# The non-inplace shared_ptr control block built on the success path.
CTRL_VTABLE = 0x64CDF38
CTRL_TYPEINFO_ADDR = 0x64CDA40
CTRL_TYPEINFO = (
    "St15_Sp_counted_ptrIPN7rocksdb11SystemClockE"
    "LN9__gnu_cxx12_Lock_policyE2EE"
)
CTRL_VTABLE_SLOTS = [0x5FCC690, 0x5FCC800, 0x5FCC750, 0x5FCC810, 0x5FCC770]
CTRL_SIZE = 0x18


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
    _exact_int(COUNTS_QWORD, "counts qword", 1 << 512, -(1 << 512))
    _exact_int(CTRL_SIZE, "ctrl size", 1 << 512, -(1 << 512))
    _exact_str(CTRL_TYPEINFO, "ctrl typeinfo")
    _exact_int(CTRL_TYPEINFO_ADDR, "ctrl typeinfo addr", 1 << 512, -(1 << 512))
    _exact_int(CTRL_VTABLE, "ctrl vtable", 1 << 512, -(1 << 512))
    _exact_list(CTRL_VTABLE_SLOTS, "ctrl vtable slots")
    _exact_pinned(CTRL_VTABLE_SLOTS, "ctrl vtable slots")
    _exact_dict(DEFAULT_INVOKERS, "default invokers")
    _exact_int(DISPATCH, "dispatch", 1 << 512, -(1 << 512))
    _exact_int(DISPATCHER, "dispatcher", 1 << 512, -(1 << 512))
    _exact_int(FIXTURE_INVOKER, "fixture invoker", 1 << 512, -(1 << 512))
    _exact_int(FIXTURE_MANAGER, "fixture manager", 1 << 512, -(1 << 512))
    _exact_int(K_CORRUPTION, "k corruption", 1 << 512, -(1 << 512))
    _exact_int(K_INVALID_ARGUMENT, "k invalid argument", 1 << 512, -(1 << 512))
    _exact_int(K_NOT_FOUND, "k not found", 1 << 512, -(1 << 512))
    _exact_int(K_NOT_SUPPORTED, "k not supported", 1 << 512, -(1 << 512))
    _exact_int(K_OK, "k ok", 1 << 512, -(1 << 512))
    _exact_int(LOOKUP, "lookup", 1 << 512, -(1 << 512))
    _exact_int(MAP_FIND, "map find", 1 << 512, -(1 << 512))
    _exact_str(MSG_LOAD_PREFIX, "msg load prefix")
    _exact_str(MSG_SHARED_PREFIX, "msg shared prefix")
    _exact_str(MSG_UNGUARDED_SUFFIX, "msg unguarded suffix")
    _exact_int(REGISTER_HELPER, "register helper", 1 << 512, -(1 << 512))
    _exact_int(REGISTRAR, "registrar", 1 << 512, -(1 << 512))
    _exact_int(RELEASE, "release", 1 << 512, -(1 << 512))
    _exact_int(STATUS_CTOR, "status ctor", 1 << 512, -(1 << 512))
    _exact_int(STATUS_MOVE_ASSIGN, "status move assign", 1 << 512, -(1 << 512))
    _exact_int(STR_CTOR, "str ctor", 1 << 512, -(1 << 512))
    _exact_str(TYPE_SYSTEM_CLOCK, "type system clock")
    _exact_int(WRAPPER, "wrapper", 1 << 512, -(1 << 512))

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _text(value, name):
    _exact_str(value, "value")
    _exact_str(name, "name")
    if type(value) is not str:
        raise ValueError("%s must be exact text" % name)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("%s must be exact text" % name)
    return value


def _bytes(value, name):
    _exact_image_data(value, "value")
    _exact_str(name, "name")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, memoryview):
        try:
            return value.cast("B").tobytes()
        except (TypeError, ValueError):
            raise ValueError("%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)


def status_message(msg1, msg2):
    """The 0x61cf670 message rule: msg1, or msg1 + ': ' + msg2."""
    _exact_str(msg1, "msg1")
    _exact_str(msg2, "msg2")
    msg1 = _text(msg1, "message")
    msg2 = _text(msg2, "message")
    if not msg2:
        return msg1
    return msg1 + ": " + msg2


class Status:
    """A rocksdb Status: code byte + optional message (state_ at +0x08)."""

    def __init__(self, code, message=""):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        _exact_str(message, "message")
        self.code = _exact(code, "status code", 0xFF)
        self.message = _text(message, "status message")

    def __eq__(self, other):
        return (isinstance(other, Status)
                and _exact(self.code, "status code", 0xFF)
                == _exact(other.code, "status code", 0xFF)
                and _text(self.message, "status message")
                == _text(other.message, "status message"))

    def __repr__(self):
        return f"Status({self.code}, {self.message!r})"


class FactoryRecord:
    """The 32-byte factory record cloned out of the registry by 0x5fd3d00.

    +0x00 functor storage (16 bytes, zero for these stateless lambdas),
    +0x10 manager function, +0x18 invoker (the creator lambda's _M_invoke).
    """

    SIZE = 0x20

    def __init__(self, manager, invoker, functor=b"\x00" * 16):
        _exact_int(manager, "manager", 1 << 512, -(1 << 512))
        _exact_int(invoker, "invoker", 1 << 512, -(1 << 512))
        _exact_image_data(functor, "functor")
        functor = _bytes(functor, "functor storage")
        if len(functor) != 16:
            raise ValueError("functor storage is 16 bytes")
        self.functor = functor
        self.manager = _exact(manager, "manager")
        self.invoker = _exact(invoker, "invoker")

    def clone(self):
        """Manager op 2 (a no-op here) plus the explicit 16-byte copy of
        the {manager, invoker} pair that 0x5fd3d00 performs."""
        return FactoryRecord(self.manager, self.invoker, self.functor)

    def destroy(self):
        """Manager op 3 (a no-op for these stateless lambdas)."""
        return None

    def __eq__(self, other):
        return (isinstance(other, FactoryRecord)
                and self.functor == other.functor
                and self.manager == other.manager
                and self.invoker == other.invoker)

    def __repr__(self):
        return (f"FactoryRecord(manager={_exact(self.manager, 'manager'):#x}, "
                f"invoker={_exact(self.invoker, 'invoker'):#x})")


class ControlBlock:
    """The 0x18-byte non-inplace shared_ptr control block (0x5fd418c).

    +0x00 vtable 0x64cdf38, +0x08 counts (1, 1), +0x10 object pointer.
    """

    def __init__(self, obj):
        if type(obj) is bool or type(obj) is float or (isinstance(obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("obj must be exact")
        self.vtable = CTRL_VTABLE
        self.use_count = 1
        self.weak_count = 1
        self.object = obj

    def __repr__(self):
        return (f"ControlBlock(vtable={self.vtable:#x}, "
                f"counts=({self.use_count},{self.weak_count}), "
                f"object={self.object!r})")


class SharedSlot:
    """A shared_ptr<SystemClock> slot: (object, control block) or empty."""

    def __init__(self):
        self.object = None
        self.control = None

    def store(self, obj, control):
        """Store a new pair, releasing the old control block first."""
        if type(obj) is bool or type(obj) is float or (isinstance(obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("obj must be exact")
        if type(control) is bool or type(control) is float or (isinstance(control, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(control) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("control must be exact")
        if (obj is None) != (control is None):
            raise ValueError("shared slot pair must be both set or empty")
        if control is not None and not isinstance(control, ControlBlock):
            raise ValueError("control must be a ControlBlock")
        old = self.control
        self.object = obj
        self.control = control
        return old

    def release(self):
        old = self.control
        self.object = None
        self.control = None
        return old


def pattern_matches(pattern, elements, name):
    """The FactoryEntry Matches rule (pinned by PR #3983).

    The query must start with the pattern. With no elements the match is
    exact. Otherwise each element matches in sequence at the current
    position (an element may be absent, ending the match there); the tail
    after the last matched element is decided by that element's mode:
    mode 2 (``://test``) requires an empty tail, mode 3 (``:``) requires
    an all-digit non-empty tail.
    """
    _exact_str(pattern, "pattern")
    if type(elements) not in (list, tuple):
        raise ValueError("elements must be an exact list or tuple")
    _exact_str(name, "name")
    pattern = _text(pattern, "pattern")
    name = _text(name, "name")
    elements = [(_text(elem, "pattern element"),
                 _exact(mode, "element mode", 0xFFFFFFFF))
                for elem, mode in elements]
    if not name.startswith(pattern):
        return False
    rest = name[len(pattern):]
    if not elements:
        return rest == ""
    pos = 0
    last_mode = None
    for elem, mode in elements:
        if rest[pos:].startswith(elem):
            pos += len(elem)
            last_mode = mode
        else:
            break
    tail = rest[pos:]
    if last_mode is None:
        return tail == ""
    if last_mode == 2:
        return tail == ""
    if last_mode == 3:
        # ASCII digits only; str.isdigit also accepts unicode digits.
        return tail != "" and tail.isascii() and tail.isdigit()
    return False


class FactoryEntry:
    """One registered factory: a PatternEntry + a std::function record.

    Layout (0x30 bytes, RegisterEncryptionBuiltins packet): +0x00 vtable,
    +0x08 PatternEntry*, +0x10 functor, +0x20 manager, +0x28 invoker.
    Vtable slot 2 forwards Matches to the PatternEntry; slot 3 forwards
    the accessor.
    """

    def __init__(self, pattern, elements, invoker, manager):
        _exact_str(pattern, "pattern")
        if type(elements) not in (list, tuple):
            raise ValueError("elements must be an exact list or tuple")
        _exact_int(invoker, "invoker", 1 << 512, -(1 << 512))
        _exact_int(manager, "manager", 1 << 512, -(1 << 512))
        self.pattern = _text(pattern, "pattern")
        self.elements = [(_text(elem, "pattern element"),
                          _exact(mode, "element mode", 0xFFFFFFFF))
                         for elem, mode in elements]
        self.record = FactoryRecord(manager, invoker)

    def matches(self, name):
        _exact_str(name, "name")
        return pattern_matches(self.pattern, self.elements, name)


class ObjectLibrary:
    """One registry library: a mutex plus the type-name -> entries map.

    The map at +0x28 is queried by 0x5fd2980 with the type name
    ("SystemClock").
    """

    def __init__(self, name):
        _exact_str(name, "name")
        self.name = _text(name, "library name")
        self.entries = {}  # type name -> [FactoryEntry]

    def map_get(self, type_name):
        _exact_str(type_name, "type_name")
        return self.entries.get(_text(type_name, "type name"))


class ObjectRegistry:
    """An ObjectRegistry: libraries vector, parent pointer (+0x60), mutex.

    The fresh per-ConfigOptions registry built by 0x61f9400 starts with an
    empty libraries vector and its parent set to the global default
    registry returned by the getter 0x61f92b0.
    """

    def __init__(self, parent=None):
        if type(parent) is bool or type(parent) is float or (isinstance(parent, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(parent) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("parent must be exact")
        if parent is not None and not isinstance(parent, ObjectRegistry):
            raise ValueError("parent must be an ObjectRegistry or None")
        self.libraries = []  # vector of ObjectLibrary, +0x00/+0x08
        self.parent = parent  # +0x60

    def add_library(self, library):
        if type(library) is bool or type(library) is float or (isinstance(library, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(library) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("library must be exact")
        if not isinstance(library, ObjectLibrary):
            raise ValueError("library must be an ObjectLibrary")
        self.libraries.append(library)


# Fixture manager/invoker addresses for the test library only. The
# registered SystemClock creators are not pinned; these stand in for the
# TimeEmulatedSystemClock registration lead (0x5fd20d0) to exercise the
# dispatch model. They are NOT binary claims.
FIXTURE_MANAGER = 0x5FD20D0
FIXTURE_INVOKER = 0x5FD20D0


def clock_library():
    """Test-fixture library with one exact-match SystemClock creator.

    Fixture only: the binary pins the 'SystemClock' map key and the
    'TimeEmulatedSystemClock' name in the registrar 0x5fd20d0, not the
    creator routine itself.
    """
    lib = ObjectLibrary("clock")
    lib.entries[TYPE_SYSTEM_CLOCK] = [
        FactoryEntry("TimeEmulatedSystemClock", [], FIXTURE_INVOKER,
                     FIXTURE_MANAGER),
    ]
    return lib


def lookup(registry, name, type_name=TYPE_SYSTEM_CLOCK):
    """0x5fd3d00: resolve `name` to a cloned FactoryRecord, or None.

    Walks the libraries vector backwards under the registry mutex
    (+0x98); per library locks its mutex and queries its map for the type
    name; the first candidate whose Matches(name) holds wins. On
    exhaustion recurses into the parent registry (+0x60); with no parent
    the out record is zeroed (None).
    """
    if type(registry) is bool or type(registry) is float or (isinstance(registry, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(registry) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("registry must be exact")
    _exact_str(name, "name")
    _exact_str(type_name, "type_name")
    name = _text(name, "name")
    type_name = _text(type_name, "type name")
    reg = registry
    seen = set()
    while reg is not None:
        if not isinstance(reg, ObjectRegistry) or id(reg) in seen:
            raise ValueError("cyclic or malformed registry chain")
        seen.add(id(reg))
        if type(reg.libraries) is not list:
            raise ValueError("libraries must be the exact vector")
        for lib in reversed(list(reg.libraries)):
            if not isinstance(lib, ObjectLibrary):
                raise ValueError("library must be an ObjectLibrary")
            candidates = lib.map_get(type_name)
            if not candidates:
                continue
            for candidate in list(candidates):
                if not isinstance(candidate, FactoryEntry):
                    raise ValueError("candidate must be a FactoryEntry")
                if candidate.matches(name):
                    return candidate.record.clone()
        reg = reg.parent
    return None


def dispatch(registry, name, out_slot, invokers,
             type_name=TYPE_SYSTEM_CLOCK):
    """0x5fd4080: build the named object into `out_slot`.

    `invokers` maps an invoker address to a callable
    ``(record, name, raw_slot, message_slot) -> raw_ptr`` modelling the
    creator lambda: it stores the new raw object pointer at the slot and
    returns it, or returns None on failure (optionally writing an error
    message into `message_slot[0]`, the dispatch's 4th string arg).
    `out_slot` is a SharedSlot; `raw_slot` is a one-element list holding
    the raw pointer the factory stored (None when the factory stored
    nothing).

    Returns (Status, out_slot).
    """
    if type(registry) is bool or type(registry) is float or (isinstance(registry, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(registry) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("registry must be exact")
    _exact_str(name, "name")
    if type(out_slot) is bool or type(out_slot) is float or (isinstance(out_slot, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(out_slot) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("out_slot must be exact")
    _exact_dict(invokers, "invokers")
    _exact_str(type_name, "type_name")
    _exact_tables()
    # Out slot and invoker table validate before the creator
    # runs, so a malformed dispatch has no creator side effect.
    if not isinstance(out_slot, SharedSlot):
        raise ValueError("out_slot must be a SharedSlot")
    if type(invokers) is not dict:
        raise ValueError("invokers must be the exact invoker map")
    record = lookup(registry, name, type_name)
    if record is None:
        return (Status(K_NOT_SUPPORTED,
                       status_message("Could not load " + type_name, name)),
                out_slot)
    creator = invokers.get(_exact(record.invoker, "invoker"))
    if not callable(creator):
        raise ValueError("no callable creator for the invoker")
    raw_slot = [None]
    message_slot = [None]
    raw = creator(record, name, raw_slot, message_slot)
    if raw is None:
        # 0x5fd4340: the factory's string arg decides the message. Empty
        # (0x88(%rsp) == 0) -> "Could not load SystemClock: <name>";
        # filled -> "<factory message>: <name>". Both are built into the
        # 0x30(%rsp) temp and move-assigned into *out by the shared tail.
        if message_slot[0] is None:
            message = status_message("Could not load " + type_name, name)
        else:
            message = status_message(message_slot[0], name)
        return Status(K_INVALID_ARGUMENT, message), out_slot
    record.destroy()  # manager op 3 (no-op for these lambdas)
    if raw_slot[0] is None:
        return (Status(K_INVALID_ARGUMENT,
                       status_message(
                           "Cannot make a shared " + type_name
                           + " from unguarded one ", name)),
                out_slot)
    control = ControlBlock(raw_slot[0])
    out_slot.store(raw_slot[0], control)
    return Status(K_OK), out_slot


def clock_creator(record, name, raw_slot, message_slot):
    """Fixture creator: stores the new clock, returns it."""
    if type(record) is bool or type(record) is float or (isinstance(record, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(record) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("record must be exact")
    _exact_str(name, "name")
    _exact_list(raw_slot, "raw_slot")
    _exact_list(message_slot, "message_slot")
    obj = ("TimeEmulatedSystemClock", name)
    raw_slot[0] = obj
    return obj


def null_creator(record, name, raw_slot, message_slot):
    """A creator that fails: returns null without storing anything."""
    if type(record) is bool or type(record) is float or (isinstance(record, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(record) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("record must be exact")
    _exact_str(name, "name")
    _exact_list(raw_slot, "raw_slot")
    _exact_list(message_slot, "message_slot")
    return None


def null_creator_with_message(record, name, raw_slot, message_slot):
    """A creator that fails and fills the string arg with a message."""
    if type(record) is bool or type(record) is float or (isinstance(record, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(record) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("record must be exact")
    _exact_str(name, "name")
    _exact_list(raw_slot, "raw_slot")
    _exact_list(message_slot, "message_slot")
    message_slot[0] = "factory refused the name"
    return None


def unguarded_creator(record, name, raw_slot, message_slot):
    """A creator that returns a raw pointer without storing it in the slot."""
    if type(record) is bool or type(record) is float or (isinstance(record, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(record) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("record must be exact")
    _exact_str(name, "name")
    _exact_list(raw_slot, "raw_slot")
    _exact_list(message_slot, "message_slot")
    return ("OrphanClock", name)


DEFAULT_INVOKERS = {
    FIXTURE_INVOKER: clock_creator,
}
