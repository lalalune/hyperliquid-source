"""Model of node #115's encryption-provider dispatch factory 0x5ffabd0
(slot 21 of the CTREncryptionProvider vtable) and its registry
dispatcher 0x5ffa710.

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The factory 0x5ffabd0 takes (Status* out, holder, name, block_size). If
the holder's cipher slot (+0x20) is already occupied it returns
kNotSupported "Cannot add keys to CTREncryptionProvider". If the name is
"ROT13" it builds a 0x28-byte ROT13BlockCipher in place (vtable 0x64cfea0,
block_size at +0x20), registers the group "ROT13BlockCipherOptions" with
the block_size map 0x65052c0, wraps the cipher in a 0x18-byte non-inplace
shared_ptr control block (vtable 0x64d0128, counts (1,1)) and stores it
into the holder, releasing the old cipher. Otherwise it copies the name
into a stack string, default-inits a ConfigOptions with 0x60bb890, and
delegates to the registry dispatcher 0x5ffa710, which pthread_once-inits
the provider registry map 0x6505278, configures the provider through the
options-map host 0x609e510, and either resets the cipher slot or
dispatches to the registry factory 0x5ff9fe0. The factory has no direct
E8 caller and no lea site: it is reached only through vtable slot 21.
"""

FACTORY = 0x5FFABD0
DISPATCHER = 0x5FFA710
WRAPPER = 0x5FFAE10
TWIN_DISPATCHER = 0x5FFBA10
TWIN_WRAPPER = 0x5FFBDE0
REG_DISPATCH = 0x5FF9FE0
REG_INIT = 0x5FF9C50
CONFIG_INIT = 0x60BB890
STR_CTOR = 0x5FF0300
CONFIGURE_HOST = 0x609E510
NULL_CONFIGURE = 0x609E2D0
REGISTER_OPTIONS = 0x6099CE0

CIPHER_SIZE = 0x28
CONTROL_SIZE = 0x18
VT_ROT13 = 0x64CFEA0
VT_CTRL = 0x64D0128
VT_CTR = 0x64CFFB0
MAP_BLOCK = 0x65052C0
MAP_REGISTRY = 0x6505278

GROUP_NAME = "ROT13BlockCipherOptions"
GATE_MESSAGE = "Cannot add keys to CTREncryptionProvider"
RESET_MESSAGE = "Cannot reset object "

TYPEINFO_CTR = "N7rocksdb21CTREncryptionProviderE"
TYPEINFO_ROT13 = "*N7rocksdb12_GLOBAL__N_116ROT13BlockCipherE"
TYPEINFO_CTRL = (
    "*St15_Sp_counted_ptrIPN7rocksdb12_GLOBAL__N_1"
    "16ROT13BlockCipherELN9__gnu_cxx12_Lock_policyE2EE"
)

# CTREncryptionProvider vtable slots pinned by this packet.
CTR_VTABLE_SLOTS = {
    0: 0x5FF2F00, 1: 0x5FF30B0, 9: 0x609D0E0, 10: 0x60986B0,
    12: 0x609DE80, 13: 0x609D980, 15: 0x5D32A30, 16: 0x5FF1030,
    17: 0x5D2CA00, 18: 0x5D2CA10, 19: 0x5FEFA30, 20: 0x5FF5140,
    21: 0x5FFABD0, 22: 0x5FF3890, 23: 0x5FF02E0, 24: 0x5FEFA40,
    25: 0x5FF49B0,
}
# _Sp_counted_ptr<ROT13BlockCipher> control-block vtable slots.
CTRL_VTABLE_SLOTS = [0x5FEFB60, 0x5FEFD10, 0x5FF0580, 0x5FEFD20, 0x5FEFC60]

MAP_BLOCK_ENTRIES = {
    "block_size": {"type": 22, "verification": 1, "flags": 0x400,
                   "offset": 0},
}

# Status codes (rocksdb::Status::Code).
K_OK = 0
K_NOT_FOUND = 1
K_NOT_SUPPORTED = 3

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
    _exact_int(CIPHER_SIZE, "cipher size", 1 << 64, -(1 << 63))
    _exact_int(CONFIGURE_HOST, "configure host", 1 << 64, -(1 << 63))
    _exact_int(CONFIG_INIT, "config init", 1 << 64, -(1 << 63))
    _exact_int(CONTROL_SIZE, "control size", 1 << 64, -(1 << 63))
    _exact_list(CTRL_VTABLE_SLOTS, "ctrl vtable slots")
    _exact_pinned(CTRL_VTABLE_SLOTS, "ctrl vtable slots")
    _exact_dict(CTR_VTABLE_SLOTS, "ctr vtable slots")
    _exact_pinned(CTR_VTABLE_SLOTS, "ctr vtable slots")
    _exact_int(DISPATCHER, "dispatcher", 1 << 64, -(1 << 63))
    _exact_int(FACTORY, "factory", 1 << 64, -(1 << 63))
    _exact_str(GATE_MESSAGE, "gate message")
    _exact_str(GROUP_NAME, "group name")
    _exact_int(K_NOT_FOUND, "k not found", 1 << 64, -(1 << 63))
    _exact_int(K_NOT_SUPPORTED, "k not supported", 1 << 64, -(1 << 63))
    _exact_int(K_OK, "k ok", 1 << 64, -(1 << 63))
    _exact_int(MAP_BLOCK, "map block", 1 << 64, -(1 << 63))
    _exact_dict(MAP_BLOCK_ENTRIES, "map block entries")
    _exact_pinned(MAP_BLOCK_ENTRIES, "map block entries")
    _exact_int(MAP_REGISTRY, "map registry", 1 << 64, -(1 << 63))
    _exact_int(MASK64, "mask64", 1 << 64, -(1 << 63))
    _exact_int(NULL_CONFIGURE, "null configure", 1 << 64, -(1 << 63))
    _exact_int(REGISTER_OPTIONS, "register options", 1 << 64, -(1 << 63))
    _exact_int(REG_DISPATCH, "reg dispatch", 1 << 64, -(1 << 63))
    _exact_int(REG_INIT, "reg init", 1 << 64, -(1 << 63))
    _exact_str(RESET_MESSAGE, "reset message")
    _exact_int(STR_CTOR, "str ctor", 1 << 64, -(1 << 63))
    _exact_int(TWIN_DISPATCHER, "twin dispatcher", 1 << 64, -(1 << 63))
    _exact_int(TWIN_WRAPPER, "twin wrapper", 1 << 64, -(1 << 63))
    _exact_str(TYPEINFO_CTR, "typeinfo ctr")
    _exact_str(TYPEINFO_CTRL, "typeinfo ctrl")
    _exact_str(TYPEINFO_ROT13, "typeinfo rot13")
    _exact_int(VT_CTR, "vt ctr", 1 << 64, -(1 << 63))
    _exact_int(VT_CTRL, "vt ctrl", 1 << 64, -(1 << 63))
    _exact_int(VT_ROT13, "vt rot13", 1 << 64, -(1 << 63))
    _exact_int(WRAPPER, "wrapper", 1 << 64, -(1 << 63))

def _qword(value, label):
    _exact_str(label, "label")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % label)
    return value & MASK64


def _byte(value, label):
    _exact_str(label, "label")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % label)
    return value & 0xFF


class Status:
    """A 16-byte Status: code + message."""

    def __init__(self, code=K_OK, message=""):
        _exact_int(code, "code", 1 << 128, -(1 << 128))
        _exact_str(message, "message")
        self.code = code
        self.message = message

    def is_ok(self):
        _exact_int(self.code, "code", 1 << 128, -(1 << 128))
        _exact_str(self.message, "message")
        return self.code == K_OK


class ControlBlock:
    """A shared_ptr control block: use/weak counts."""

    def __init__(self, use_count=1, weak_count=1):
        _exact_int(use_count, "use_count", 1 << 128, -(1 << 128))
        _exact_int(weak_count, "weak_count", 1 << 128, -(1 << 128))
        self.use_count = use_count
        self.weak_count = weak_count
        self.destroyed = False
        self.vtable = None

    def release(self):
        _exact_int(self.use_count, "use_count", 1 << 128, -(1 << 128))
        _exact_int(self.weak_count, "weak_count", 1 << 128, -(1 << 128))
        self.use_count -= 1
        if self.use_count == 0:
            self.destroyed = True
            return True
        return False


class SharedPtr:
    """A shared_ptr: (ptr, control)."""

    def __init__(self, ptr=None, control=None):
        if control is not None and type(control) is not ControlBlock:
            raise ValueError("control must be an exact ControlBlock")
        self.ptr = ptr
        self.control = control

    def is_null(self):
        if self.control is not None and type(self.control) is not ControlBlock:
            raise ValueError("control must be an exact ControlBlock")
        return self.ptr is None


class ROT13BlockCipher:
    """A 0x28-byte ROT13BlockCipher (vtable 0x64cfea0)."""

    SIZE = 0x28

    def __init__(self, block_size):
        self.vtable = VT_ROT13
        self.block_size = _qword(block_size, "block_size")  # +0x20, 8-byte store
        self.groups_registered = []

    def register_group(self, name, options_map):
        _exact_str(name, "name")
        _exact_int(options_map, "options_map", 1 << 128, -(1 << 128))
        self.groups_registered.append((name, options_map))


class Holder:
    """The holder whose cipher shared_ptr lives at +0x20/+0x28."""

    def __init__(self, cipher=None):
        if cipher is not None and type(cipher) is not SharedPtr:
            raise ValueError("cipher must be an exact SharedPtr")
        self.cipher = cipher if cipher is not None else SharedPtr()

    def store_cipher(self, new):
        if type(new) is not SharedPtr:
            raise ValueError("new must be an exact SharedPtr")
        old = self.cipher
        self.cipher = new
        if old.control is not None and not old.is_null():
            old.control.release()
        return old


def dispatch(name, block_size, holder):
    """The 0x5ffabd0 dispatch factory.

    Returns (status, outcome) where outcome is "gate-error", "rot13" or
    "delegate". On the ROT13 path the holder receives the new cipher and
    the outcome carries the cipher and its control block.
    """
    _exact_str(name, "name")
    if type(holder) is not Holder:
        raise ValueError("holder must be an exact Holder")
    _exact_tables()
    if not holder.cipher.is_null():
        return (Status(K_NOT_SUPPORTED, GATE_MESSAGE), "gate-error")
    block_size = _qword(block_size, "block_size")
    if name == "ROT13":
        cipher = ROT13BlockCipher(block_size)
        cipher.register_group(GROUP_NAME, MAP_BLOCK)
        control = ControlBlock(use_count=1, weak_count=1)
        control.vtable = VT_CTRL
        wrapped = SharedPtr(cipher, control)
        holder.store_cipher(wrapped)
        return (Status(K_OK), ("rot13", cipher, control))
    return (Status(K_OK), ("delegate", name, block_size))


class ConfigOptions:
    """ConfigOptions as default-initialized by 0x60bb890."""

    def __init__(self):
        self.flags_word = 0x01010100  # +0x00
        self.plus_0x10 = 1
        self.delimiter = ";"  # +0x18 (0x3b)
        self.plus_0x28 = 0
        self.plus_0x2c = 0xFF
        self.plus_0x30 = 0x80000
        self.byte_0x01 = 0x01  # second byte of the flags word

    def byte_01(self):
        _exact_int(self.byte_0x01, "byte_0x01", 1 << 128, -(1 << 128))
        return self.byte_0x01


def string_from_cstr(text):
    """The 0x5ff0300 string ctor: SSO for <= 15 bytes, heap above."""
    _exact_str(text, "text")
    return {"text": text, "heap": len(text) > 15}


def registry_dispatcher(name, opts, holder, configure):
    """The 0x5ffa710 registry dispatcher, driven by a configure outcome.

    `configure` is a dict with keys: status (Status from 0x609e510),
    out_name (str, "" when empty) and map_nonempty (bool). Returns
    (status, outcome) where outcome is one of "configure-error",
    "factory-dispatch", "reset-error", "reset-ok".
    """
    _exact_str(name, "name")
    if type(opts) is not ConfigOptions:
        raise ValueError("opts must be exact ConfigOptions")
    if type(holder) is not Holder:
        raise ValueError("holder must be an exact Holder")
    _exact_dict(configure, "configure")
    if set(configure) != {"status", "out_name", "map_nonempty"}:
        raise ValueError("configure keys must be exact")
    if type(configure["status"]) is not Status:
        raise ValueError("status must be an exact Status")
    _exact_str(configure["out_name"], "out_name")
    _exact_bool(configure["map_nonempty"], "map_nonempty")
    _exact_tables()
    status = configure["status"]
    if not status.is_ok():
        return (status, "configure-error")
    if configure["out_name"]:
        return (Status(K_OK), ("factory-dispatch", configure["out_name"]))
    if configure["map_nonempty"]:
        return (Status(K_NOT_SUPPORTED, RESET_MESSAGE), "reset-error")
    holder.cipher = SharedPtr()
    return (Status(K_OK), "reset-ok")


def dispatcher_factory_tail(code, opts_byte_01):
    """The 0x5ffa710 factory-dispatch tail after 0x5ff9fe0 returns.

    Returns "swallow-to-ok" when a code-3 result is swallowed to kOk,
    "null-configure" when a code-0 result falls through to 0x609e2d0,
    and "propagate" otherwise.
    """
    _exact_int(code, "code", 1 << 128, -(1 << 128))
    opts_byte_01 = _byte(opts_byte_01, "opts_byte_01")
    if opts_byte_01 != 0 and code == 3:
        return "swallow-to-ok"
    if opts_byte_01 == 0 and code == 0:
        return "null-configure"
    return "propagate"


def wrapper_id_guard(rcx_count, rcx_name_starts_with_id, r8_plus_0x08):
    """The 0x5ffae10 'id'-guard wrapper.

    Returns "clear" when rcx+0x08 == 2, the rcx name starts with "id"
    (0x6469) and r8+0x08 == 0; otherwise "forward" to the dispatcher.
    """
    _exact_bool(rcx_name_starts_with_id, "rcx_name_starts_with_id")
    if _qword(rcx_count, "rcx_count") != 2:
        return "forward"
    if not rcx_name_starts_with_id:
        return "forward"
    if _qword(r8_plus_0x08, "r8_plus_0x08") == 0:
        return "clear"
    return "forward"
