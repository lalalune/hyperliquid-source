"""Python model of node #115 rocksdb::ConfigOptions default construction.

Pinned by research/work-items/RE-001-configoptions-default-ctor-115/:
  - ConfigOptions::ConfigOptions() 0x60bb890..0x60bb932 (162 B)
  - ConfigOptions::~ConfigOptions() 0x5e33fb0..0x5e33fea (58 B)
  - ObjectRegistry::NewInstance() 0x61f9400..0x61f963e
  - the nine construction sites (see SITES) and their per-site overrides.

Layout (80 bytes, 0x50):
  +0x00  flag bytes 0-3 (defaults 0,1,1,1; C++ names open)
  +0x04  flag byte 4 (default 0; C++ name open)
  +0x08  delimiter std::string (default ";", SSO)
  +0x28  u32 scalar (default 0; C++ name open)
  +0x2c  u8 scalar (default 0xff; C++ name open)
  +0x30  u64 scalar (default 0x80000; C++ name open)
  +0x38  env (Env*, raw; Env::Default())
  +0x40  registry (shared_ptr<ObjectRegistry>, NewInstance child of Default)

The model keeps observations, inferred names and unknowns separate: fields
whose C++ name is not pinned are named flag0..flag4 / scalar28 / scalar2c /
scalar30.
"""

# Defaults written by the ctor, in order.
FLAG_DEFAULTS = (0, 1, 1, 1, 0)
DELIMITER_DEFAULT = ";"
SCALAR28_DEFAULT = 0
SCALAR2C_DEFAULT = 0xFF
SCALAR30_DEFAULT = 0x80000
SIZE_BYTES = 0x50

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
    _exact_str(DELIMITER_DEFAULT, "delimiter default")
    _exact_tuple(FLAG_DEFAULTS, "flag defaults")
    _exact_pinned(FLAG_DEFAULTS, "flag defaults")
    _exact_int(SCALAR28_DEFAULT, "scalar28 default", 1 << 512, -(1 << 512))
    _exact_int(SCALAR2C_DEFAULT, "scalar2c default", 1 << 512, -(1 << 512))
    _exact_int(SCALAR30_DEFAULT, "scalar30 default", 1 << 512, -(1 << 512))
    _exact_list(SITES, "sites")
    _exact_int(SIZE_BYTES, "size bytes", 1 << 512, -(1 << 512))

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _byte(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    return _exact(value, name, 0xFF)


def _dword(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & 0xFFFFFFFF


# The nine construction sites: (call site, host, config address, overrides,
# consumer). Overrides are (offset, value) applied after the ctor returns.
SITES = [
    ("0x5d8eacf", "ColumnFamilyData::SetOptions", "rsp+0x510",
     [("+0x04", 1)], "apply helper 0x60c4550"),
    ("0x5e3406f", "CompactionServiceResult::Write", "rsp+0x00",
     [("+0x03", 0)], "OptionTypeInfo::SerializeType 0x60bbe50"),
    ("0x5e34458", "CompactionServiceResult::Read", "rsp+0x50",
     [("+0x00", 1), ("+0x03", 0)], "OptionTypeInfo::ParseType 0x60c1bb0"),
    ("0x5ffad84", "CTREncryptionProvider::AddCipher", "rsp+0x40",
     [], "cipher factory 0x5ffa710"),
    ("0x60a1dcf", "GetMutableDBOptionsFromStrings", "rsp+0x00",
     [], "OptionTypeInfo::ParseType 0x60c18b0"),
    ("0x60a20cd", "MutableDBOptionsAreEqual", "rbp-0x90",
     [], "OptionTypeInfo::StructsAreEqual 0x60bfda0"),
    ("0x60d4a48", "PersistRocksDBOptions (outer)", "rbp-0x90",
     [("+0x08", "\n  "), ("+0x03", 0)],
     "PersistRocksDBOptions (inner) 0x60d2820"),
    ("0x612073b", "BlockBasedTable::Open", "rbp-0x190",
     [], "SliceTransform create host 0x61ca3d0"),
    ("0x61c83aa", "SliceTransform::AsString", "rsp+0x20",
     [("+0x08", ";")], "Configurable::ToString 0x60971c0"),
]


class Env:
    """The default Env singleton returned by Env::Default() 0x5fe2860."""

    _default = None

    def __init__(self, name="PosixEnv"):
        _exact_str(name, "name")
        self.name = name

    @classmethod
    def Default(cls):
        if type(cls) is bool or type(cls) is float or (isinstance(cls, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cls) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cls must be exact")
        if cls._default is None:
            cls._default = cls()
        return cls._default


class ControlBlock:
    """A _Sp_counted_ptr_inplace control block (0xd0 bytes).

    vtable 0x64d8f00 for ObjectRegistry blocks (slot 0 -> D1 0x61f8130).
    Counts are the packed (use, weak) pair from 0x459b20: 0x100000001.
    """

    VTABLE = 0x64D8F00
    SIZE = 0xD0

    def __init__(self, obj, vtable=VTABLE):
        if type(obj) is bool or type(obj) is float or (isinstance(obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("obj must be exact")
        _exact_int(vtable, "vtable", 1 << 512, -(1 << 512))
        self.obj = obj
        self.vtable = _exact(vtable, "vtable")
        self.use_count = 1
        self.weak_count = 1
        self.disposed = False
        self.destroyed = False

    def dispose(self, trace):
        _exact_list(trace, "trace")
        # _M_dispose order (NewInstance block): parent release, map tree,
        # names, libraries. The model records the order, not the contents.
        trace.append("dispose: release parent, destroy map, destroy names, "
                     "destroy libraries")
        self.disposed = True

    def destroy(self, trace):
        _exact_list(trace, "trace")
        trace.append("destroy: operator delete 0xd0")
        self.destroyed = True


class SharedPtr:
    """A std::shared_ptr: (ptr, control block)."""

    def __init__(self, ptr, cb):
        if type(ptr) is bool or type(ptr) is float or (isinstance(ptr, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ptr) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ptr must be exact")
        if type(cb) is bool or type(cb) is float or (isinstance(cb, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cb) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cb must be exact")
        self.ptr = ptr
        self.cb = cb

    def release(self, trace, selector_zero=True):
        """_M_release 0x5d350c0 with the 0x64ed290 selector byte.

        selector_zero=True models the lock-addl path (byte at 0x64ed290 is
        0); False models the plain-addl path. The (1,1) fast path calls
        the vtable dispose slot then the destroy slot.
        """
        _exact_list(trace, "trace")
        if isinstance(selector_zero, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(selector_zero) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("selector_zero must be exact")
        # A null control block returns without reading the
        # selector byte at all (unread on that arm).
        if self.cb is None:
            trace.append("release: null control block, return")
            return
        # Selector is one byte (bool is its 0/1 spelling); counts
        # are dwords, validated before any decrement.
        if type(selector_zero) is not bool:
            selector_zero = _byte(selector_zero, "selector") == 0
        use_count = _dword(self.cb.use_count, "use count")
        weak_count = _dword(self.cb.weak_count, "weak count")
        if (use_count, weak_count) == (1, 1):
            trace.append("release: (1,1) fast path")
            self.cb.dispose(trace)
            self.cb.destroy(trace)
            self.cb.use_count = 0
            self.cb.weak_count = 0
            return
        old = use_count
        if selector_zero:
            trace.append("release: selector 0, lock addl -1")
        else:
            trace.append("release: selector non-zero, plain addl -1")
        self.cb.use_count = (use_count - 1) & 0xFFFFFFFF
        if old == 1:
            # __exchange_and_add_dispatch returned 1: last use.
            trace.append("release: last use, _M_release_last_use_cold")
            self.cb.dispose(trace)
            self.cb.weak_count = (weak_count - 1) & 0xFFFFFFFF
            if self.cb.weak_count == 0:
                self.cb.destroy(trace)


class ObjectRegistry:
    """A 0xc0-byte ObjectRegistry (object at control block +0x10).

    parent lives at registry+0x60; +0x70..+0xb7 are zero at construction
    (NewInstance zeroes them, including the mutex slot at +0x98).
    """

    SIZE = 0xC0
    PARENT_OFFSET = 0x60
    ZEROED_LO = 0x70
    ZEROED_HI = 0xB8

    _default = None

    def __init__(self, parent=None):
        if type(parent) is bool or type(parent) is float or (isinstance(parent, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(parent) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("parent must be exact")
        self.parent = parent
        self.libraries = []
        self.names = []
        self.map = {}
        self.zeroed = (self.ZEROED_LO, self.ZEROED_HI)

    @classmethod
    def Default(cls):
        if type(cls) is bool or type(cls) is float or (isinstance(cls, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cls) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cls must be exact")
        if cls._default is None:
            cls._default = cls()
        return cls._default

    @classmethod
    def NewInstance(cls):
        """ObjectRegistry::NewInstance() 0x61f9400.

        Fresh 0xd0 control block + fresh registry whose parent is the
        Default singleton (held by one reference); +0x70..+0xb7 zeroed.
        Returns the shared_ptr by value (ptr, cb).
        """
        if type(cls) is bool or type(cls) is float or (isinstance(cls, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cls) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cls must be exact")
        parent = cls.Default()
        child = cls(parent=parent)
        cb = ControlBlock(child)
        # The stack temp's reference to the parent is released after the
        # copy into the child's parent slot: net one reference held.
        return SharedPtr(child, cb)


class ConfigOptions:
    """A 0x50-byte rocksdb::ConfigOptions, as built by the default ctor."""

    def __init__(self):
        # movl $0x1010100,(%rdi); movb $0x0,0x4(%rdi)
        self.flag0, self.flag1, self.flag2, self.flag3, self.flag4 = \
            FLAG_DEFAULTS
        # SSO string ";" at +0x08 (ptr=this+0x18, len 1, buf 0x3b).
        self.delimiter = DELIMITER_DEFAULT
        # movl $0x0,0x28(%rdi); movb $0xff,0x2c(%rdi);
        # movq $0x80000,0x30(%rdi)
        self.scalar28 = SCALAR28_DEFAULT
        self.scalar2c = SCALAR2C_DEFAULT
        self.scalar30 = SCALAR30_DEFAULT
        # Env::Default() twice; the first store is dead (same pointer).
        self.env = Env.Default()
        self.env = Env.Default()
        # ObjectRegistry::NewInstance() returns by value into +0x40.
        self.registry = ObjectRegistry.NewInstance()

    @classmethod
    def default(cls):
        if type(cls) is bool or type(cls) is float or (isinstance(cls, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cls) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cls must be exact")
        return cls()

    def flags(self):
        return tuple(_byte(getattr(self, "flag%d" % i), "flag byte")
                     for i in range(5))

    def set_flag(self, index, value):
        _exact_int(index, "index", 1 << 512, -(1 << 512))
        if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("value must be exact")
        if type(index) is not int or not 0 <= index <= 4:
            raise ValueError("flag index must be an exact index 0..4")
        setattr(self, "flag%d" % index, _byte(value, "flag byte"))

    def apply_override(self, offset, value):
        """Apply one post-ctor site override, by field offset."""
        _exact_str(offset, "offset")
        if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("value must be exact")
        if offset == "+0x00":
            self.set_flag(0, value)
        elif offset == "+0x01":
            self.set_flag(1, value)
        elif offset == "+0x02":
            self.set_flag(2, value)
        elif offset == "+0x03":
            self.set_flag(3, value)
        elif offset == "+0x04":
            self.set_flag(4, value)
        elif offset == "+0x08":
            if type(value) is not str:
                raise ValueError("delimiter must be exact text")
            self.delimiter = value
        elif offset == "+0x28":
            self.scalar28 = _dword(value, "scalar +0x28")
        elif offset == "+0x2c":
            self.scalar2c = _byte(value, "scalar +0x2c")
        elif offset == "+0x30":
            self.scalar30 = _exact(value, "scalar +0x30")
        else:
            raise ValueError("unknown ConfigOptions offset %r"
                             % (offset,))

    def destroy(self, trace=None):
        """ConfigOptions::~ConfigOptions() 0x5e33fb0: release the registry
        shared_ptr (+0x48 control block), then dispose the delimiter
        string (+0x08). The raw env pointer is not released."""
        if trace is not None:
            _exact_list(trace, "trace")
        trace = [] if trace is None else trace
        self.registry.release(trace)
        if len(self.delimiter) > 15:
            trace.append("dispose delimiter: heap buffer freed")
        else:
            trace.append("dispose delimiter: SSO, no free")
        return trace

    def copy(self, trace=None):
        """The inner PersistRocksDBOptions field-by-field copy
        (0x60d2820..0x60d290f): flags dword + flag byte, delimiter via the
        string copy helper, u32/u8/qword scalars, env pointer, registry
        shared_ptr with the use-count bump."""
        if trace is not None:
            _exact_list(trace, "trace")
        trace = [] if trace is None else trace
        # Validate every copied field before the use-count bump.
        flags = self.flags()
        if type(self.delimiter) is not str:
            raise ValueError("delimiter must be exact text")
        scalar28 = _dword(self.scalar28, "scalar +0x28")
        scalar2c = _byte(self.scalar2c, "scalar +0x2c")
        scalar30 = _exact(self.scalar30, "scalar +0x30")
        # The env pointer and registry ptr are copied as object
        # tokens; a non-object spelling (bool/float/text) in
        # either slot refuses before the bump, like every other
        # copied field.
        if not isinstance(self.env, Env):
            raise ValueError("env must be an Env pointer token")
        if not isinstance(self.registry.ptr, ObjectRegistry):
            raise ValueError("registry ptr must be a registry token")
        use_count = _dword(self.registry.cb.use_count, "use count")
        other = ConfigOptions.__new__(ConfigOptions)
        other.flag0, other.flag1, other.flag2, other.flag3, other.flag4 = \
            flags
        other.delimiter = self.delimiter
        trace.append("copy delimiter via string copy helper")
        other.scalar28 = scalar28
        other.scalar2c = scalar2c
        other.scalar30 = scalar30
        other.env = self.env
        other.registry = SharedPtr(self.registry.ptr, self.registry.cb)
        self.registry.cb.use_count = (use_count + 1) & 0xFFFFFFFF
        trace.append("copy registry: use-count bump")
        return other


def site_config(call_site):
    """Build the ConfigOptions a construction site ends up with: default
    ctor plus that site's post-ctor overrides."""
    _exact_str(call_site, "call_site")
    _exact_tables()
    if type(call_site) is not str:
        raise ValueError("call site must be exact text")
    for site, _host, _addr, overrides, _consumer in SITES:
        if site == call_site:
            cfg = ConfigOptions.default()
            for offset, value in overrides:
                cfg.apply_override(offset, value)
            return cfg
    raise ValueError("unknown construction site " + call_site)


def bbtopen_gate(name_present, transform_present):
    """BlockBasedTable::Open constructs only when a stored prefix-extractor
    name exists and no transform is instantiated yet."""
    _exact_bool(name_present, "name_present")
    _exact_bool(transform_present, "transform_present")
    return bool(name_present) and not bool(transform_present)


def persist_scalar30(db_options_220):
    """Outer Persist: +0x30 keeps the 0x80000 default unless
    DBOptions+0x220 is non-null, in which case it is overwritten."""
    if db_options_220 is not None:
        _exact_int(db_options_220, "db_options_220", 1 << 512, -(1 << 512))
    if db_options_220 is None:
        return SCALAR30_DEFAULT
    return _exact(db_options_220, "DBOptions+0x220")
