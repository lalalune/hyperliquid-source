"""Model of node #115's RegisterEncryptionBuiltins registrar.

Pins the complete behavior of the lambda inside
``rocksdb::_GLOBAL__N_1::RegisterEncryptionBuiltins()`` (host
0x5ff88c0..0x5ff9c50, reached once via the 9-byte tail-call thunk
0x5ff9c50 from two pthread_once call sites):

  * block 1 creates the ``encryption`` ObjectLibrary (0x90-byte
    make_shared block, control-block vtable 0x64d00f0, counts
    0x100000001, version float 1.0) and appends it to the
    ObjectRegistry libraries vector under the registry mutex;
  * blocks 2-4 register three FactoryEntry records through the
    helper 0x5ff8260 (find-or-insert on the registry map, append
    one qword to the name's vector):
      1. name ``EncryptionProvider``, creator E_ (``_M_invoke``
         0x5ff6d60, manager 0x5fefa50), pattern ``CTR``,
         element ``://test`` mode 2;
      2. name ``EncryptionProvider``, creator E0 (``_M_invoke``
         0x5ff6a00, manager 0x5fefa80), pattern ``1://test``,
         no elements;
      3. name ``BlockCipher``, creator E_ (``_M_invoke`` 0x5ff7120,
         manager 0x5fefab0), pattern ``ROT13``, element ``:``
         mode 3.
  * PatternEntry matching follows the pinned str-match 0x61f8430
    and elem-match 0x61f8280 semantics (PR #3983): an empty
    +0x58 vector means exact match only; otherwise the query must
    start with the pattern, every +0x58 element must match in
    sequence, and the tail is decided by the last element's mode.

FactoryEntry layout (0x30 bytes): +0x00 vtable, +0x08 PatternEntry*,
+0x10..+0x20 the std::function functor storage (16 zero bytes for
these stateless lambdas), +0x20 manager, +0x28 invoker.  D2 destroys
the function via manager(this+0x10, this+0x10, op 3) and deletes
the PatternEntry through its vtable slot 1.

The creator lambdas:
  * E0 (0x5ff6a00) builds a CTREncryptionProvider via C1 0x5ff6880
    from a BlockCipher looked up in the registry, and registers
    options via Configurable::RegisterOptions 0x6099ce0.
  * E_ (0x5ff6d60) checks EndsWith(name, "://test") (0x61d1390);
    on the true branch it resolves ``ROT13BlockCipherOptions``
    (literal 0x443890) and then builds the provider via C1;
    on the false branch it builds the provider directly.
  * BlockCipher E_ (0x5ff7120) finds ':' in the name, builds
    ``ROT13BlockCipherOptions``, and creates the ROT13 cipher;
    a bad substring throws out_of_range (format at 0x958cf8,
    ``basic_string::substr`` at 0x43e542).

Environment limits: no cargo/rustc on this VM; the model is the
deterministic Python layer, verified against the raw binary.
"""

# --- pinned addresses -------------------------------------------------

HOST = 0x5FF88C0
HOST_COLD = 0x5FF844A
THUNK = 0x5FF9C50
REGISTER_HELPER = 0x5FF8260
STRING_CTOR = 0x5FF0300
STRING_RANGE = 0x5FEFD80
VEC_GROW = 0x5FF7420
REG_GETTER = 0x61F92B0  # pinned by PR #4015
FIND_OR_INSERT = 0x5FD1DA0  # pinned by PR #3983
VEC_INSERT = 0x5FD17C0  # pinned by PR #3983

LIBRARY_VTABLE = 0x64D00F0
LIBRARY_TYPEINFO = 0x64CF808
LIBRARY_COUNTS = 0x100000001
LIBRARY_VERSION = 1.0
LIBRARY_NAME = "encryption"

PATTERN_VTABLE = 0x64D8ED0
PATTERN_TYPEINFO = 0x64D8E90

FACTORY_VTABLE_ENC = 0x64D0090
FACTORY_VTABLE_CIPHER = 0x64D00C0

CREATORS = {
    "E_": {"invoke": 0x5FF6D60, "manager": 0x5FEFA50,
           "typeinfo": 0x64CF7B8, "kind": "EncryptionProvider"},
    "E0": {"invoke": 0x5FF6A00, "manager": 0x5FEFA80,
           "typeinfo": 0x64CF7C8, "kind": "EncryptionProvider"},
    "Cipher": {"invoke": 0x5FF7120, "manager": 0x5FEFAB0,
               "typeinfo": 0x64CF7D8, "kind": "BlockCipher"},
}

CTR_PROVIDER_CTOR = 0x5FF6880
REGISTER_OPTIONS = 0x6099CE0
ENDS_WITH = 0x61D1390
ROT13_OPTIONS = "ROT13BlockCipherOptions"


# --- small helpers ----------------------------------------------------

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
    _exact_dict(CREATORS, "creators")
    _exact_pinned(CREATORS, "creators")
    _exact_int(CTR_PROVIDER_CTOR, "ctr provider ctor", 1 << 512, -(1 << 512))
    _exact_int(ENDS_WITH, "ends with", 1 << 512, -(1 << 512))
    _exact_int(FACTORY_VTABLE_CIPHER, "factory vtable cipher", 1 << 512, -(1 << 512))
    _exact_int(FACTORY_VTABLE_ENC, "factory vtable enc", 1 << 512, -(1 << 512))
    _exact_int(FIND_OR_INSERT, "find or insert", 1 << 512, -(1 << 512))
    _exact_int(HOST, "host", 1 << 512, -(1 << 512))
    _exact_int(HOST_COLD, "host cold", 1 << 512, -(1 << 512))
    _exact_int(LIBRARY_COUNTS, "library counts", 1 << 512, -(1 << 512))
    _exact_str(LIBRARY_NAME, "library name")
    _exact_int(LIBRARY_TYPEINFO, "library typeinfo", 1 << 512, -(1 << 512))
    _exact_float(LIBRARY_VERSION, "library version")
    _exact_int(LIBRARY_VTABLE, "library vtable", 1 << 512, -(1 << 512))
    _exact_int(PATTERN_TYPEINFO, "pattern typeinfo", 1 << 512, -(1 << 512))
    _exact_int(PATTERN_VTABLE, "pattern vtable", 1 << 512, -(1 << 512))
    _exact_int(REGISTER_HELPER, "register helper", 1 << 512, -(1 << 512))
    _exact_int(REGISTER_OPTIONS, "register options", 1 << 512, -(1 << 512))
    _exact_int(REG_GETTER, "reg getter", 1 << 512, -(1 << 512))
    _exact_str(ROT13_OPTIONS, "rot13 options")
    _exact_int(STRING_CTOR, "string ctor", 1 << 512, -(1 << 512))
    _exact_int(STRING_RANGE, "string range", 1 << 512, -(1 << 512))
    _exact_int(THUNK, "thunk", 1 << 512, -(1 << 512))
    _exact_int(VEC_GROW, "vec grow", 1 << 512, -(1 << 512))
    _exact_int(VEC_INSERT, "vec insert", 1 << 512, -(1 << 512))

def ends_with(name, suffix):
    """rocksdb::EndsWith 0x61d1390."""
    _exact_str(name, "name")
    _exact_str(suffix, "suffix")
    return name.endswith(suffix)


class GrowableVector:
    """std::vector growth as used by the libraries vector and the
    PatternEntry +0x58 element vector: capacity doubles on growth
    (vec-insert 0x5fd17c0 / grow 0x5ff7420), elements are preserved
    in order, strings are deep-copied."""

    def __init__(self):
        self.items = []
        self.capacity = 0

    def _grow(self):
        self.capacity = 1 if self.capacity == 0 else 2 * self.capacity

    def append(self, item):
        if type(item) is bool or type(item) is float or (isinstance(item, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(item) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("item must be exact")
        if len(self.items) == self.capacity:
            self._grow()
        self.items.append(item)

    def __len__(self):
        return len(self.items)

    def __iter__(self):
        return iter(self.items)

    def __getitem__(self, i):
        _exact_int(i, "i", 1 << 512, -(1 << 512))
        return self.items[i]


# --- PatternEntry ------------------------------------------------------

class PatternEntry:
    """0x70-byte record, vtable 0x64d8ed0.

    +0x08 pattern string, +0x28 pattern-length copy,
    +0x30 vector of plain strings (empty in all three entries here),
    +0x48 flag byte, +0x50 pointer (0), +0x58 vector of
    0x28-byte {string, mode u32} elements.
    """

    def __init__(self, pattern, elements=(), flag=1, offset50=0):
        _exact_str(pattern, "pattern")
        if type(elements) not in (list, tuple):
            raise ValueError("elements must be an exact list or tuple")
        _exact_int(flag, "flag", 1 << 512, -(1 << 512))
        _exact_int(offset50, "offset50", 1 << 512, -(1 << 512))
        self.pattern = pattern
        self.elements = [(s, int(m)) for s, m in elements]
        self.flag = flag
        self.offset50 = offset50

    def _elem_match(self, pos, query, mode, element):
        """Per-element matcher 0x61f8280.  Returns the new position,
        or -1 on failure.  Mode 2: the element must occur AT pos.
        Modes 0/1: string::find from pos+1.  Mode 3: like 0/1 but
        the gap (after an optional '-') must be all digits.
        Mode 4: like 3 but the gap may contain at most one '.'
        and must hold at least one digit."""
        _exact_int(pos, "pos", 1 << 512, -(1 << 512))
        _exact_str(query, "query")
        _exact_int(mode, "mode", 1 << 512, -(1 << 512))
        _exact_str(element, "element")
        if mode == 2:
            if query[pos:pos + len(element)] == element:
                return pos + len(element)
            return -1
        start = pos + 1
        found = query.find(element, start)
        if found < 0:
            return -1
        gap = query[pos:found]
        if mode in (3, 4):
            body = gap[1:] if gap.startswith("-") else gap
            if mode == 3:
                if not body or not body.isdigit():
                    return -1
            else:  # mode 4
                if not body or body.count(".") > 1:
                    return -1
                if not body.replace(".", "").isdigit():
                    return -1
                if not any(c.isdigit() for c in body):
                    return -1
        return found + len(element)

    def matches(self, query):
        """str-match 0x61f8430 (entry, pattern, pattern_len, query,
        query_len) as pinned by PR #3983."""
        _exact_str(query, "query")
        pattern = self.pattern
        if not self.elements:
            # Empty +0x58 vector: exact match only; the +0x48
            # flag is NOT checked on this path.
            return query == pattern
        if len(query) == len(pattern):
            # Equal lengths with a non-empty vector: exact match,
            # and the +0x48 flag must be set.
            return query == pattern and self.flag != 0
        if len(query) < len(pattern):
            return False
        if not query.startswith(pattern):
            return False
        if len(query) < self.offset50 + len(pattern):
            return False
        # Every +0x58 element must match in sequence; element 0
        # is governed by the initial mode 2, and the mode
        # governing element i+1 is stored in element i's +0x20.
        pos = len(pattern)
        mode = 2
        for element, elem_mode in self.elements:
            pos = self._elem_match(pos, query, mode, element)
            if pos < 0:
                return False
            mode = elem_mode
        # The tail is decided by the last element's mode.
        tail = query[pos:]
        if mode == 2:
            return pos == len(query)
        if mode in (3, 4):
            body = tail[1:] if tail.startswith("-") else tail
            if not body:
                return False
            if mode == 3:
                return body.isdigit()
            # Mode 4: dotted digits, at most one '.', at least
            # one digit.
            if body.count(".") > 1:
                return False
            return (body.replace(".", "").isdigit()
                    and any(c.isdigit() for c in body))
        return True


# --- FactoryEntry ------------------------------------------------------

class FactoryEntry:
    """0x30-byte record: +0x00 vtable, +0x08 PatternEntry*,
    +0x10..+0x20 std::function functor storage (16 zero bytes),
    +0x20 manager, +0x28 invoker."""

    def __init__(self, kind, pattern_entry, creator):
        _exact_str(kind, "kind")
        _exact_obj(pattern_entry, "pattern_entry")
        if type(creator) is bool or type(creator) is float or (isinstance(creator, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(creator) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("creator must be exact")
        self.kind = kind  # 'EncryptionProvider' or 'BlockCipher'
        self.pattern_entry = pattern_entry
        self.creator = creator  # key into CREATORS
        self.vtable = (FACTORY_VTABLE_ENC if kind == "EncryptionProvider"
                       else FACTORY_VTABLE_CIPHER)
        self.functor = bytes(16)
        self.manager = CREATORS[creator]["manager"]
        self.invoker = CREATORS[creator]["invoke"]

    def matches(self, query):
        _exact_str(query, "query")
        return self.pattern_entry.matches(query)

    def create(self, name, registry):
        """Dispatch to the creator lambda's _M_invoke."""
        _exact_str(name, "name")
        _exact_obj(registry, "registry")
        if self.creator == "E0":
            return invoke_e0(name, registry)
        if self.creator == "E_":
            return invoke_e_(name, registry)
        return invoke_cipher(name)


def manager_op(manager_addr, op):
    """The std::function managers 0x5fefa50 / 0x5fefa80 / 0x5fefab0:
    op 0 returns the typeinfo address, op 1 clones the functor,
    op 2 and op 3 are no-ops here (op 2 returns false, op 3
    destroys nothing for these stateless lambdas)."""
    _exact_int(manager_addr, "manager_addr", 1 << 512, -(1 << 512))
    _exact_int(op, "op", 1 << 512, -(1 << 512))
    if op == 0:
        for info in CREATORS.values():
            if info["manager"] == manager_addr:
                return info["typeinfo"]
        raise KeyError(manager_addr)
    if op == 1:
        return "clone"
    if op in (2, 3):
        return False
    raise ValueError(op)


# --- creator lambdas ----------------------------------------------------

def invoke_e0(name, registry):
    """_M_invoke 0x5ff6a00: build a CTREncryptionProvider via C1
    0x5ff6880 from a BlockCipher looked up in the registry, then
    register options via Configurable::RegisterOptions 0x6099ce0."""
    _exact_str(name, "name")
    _exact_obj(registry, "registry")
    cipher = registry.lookup_block_cipher(name)
    return {
        "provider": "CTREncryptionProvider",
        "ctor": CTR_PROVIDER_CTOR,
        "cipher": cipher,
        "options_registered": True,
        "register_options": REGISTER_OPTIONS,
    }


def invoke_e_(name, registry):
    """_M_invoke 0x5ff6d60: if EndsWith(name, "://test") resolve
    ROT13BlockCipherOptions and build the provider via C1;
    otherwise build the provider directly (fallback at 0x5ff6f70)."""
    _exact_str(name, "name")
    _exact_obj(registry, "registry")
    resolved_rot13 = ends_with(name, "://test")
    result = {
        "provider": "CTREncryptionProvider",
        "ctor": CTR_PROVIDER_CTOR,
        "resolved_rot13_options": resolved_rot13,
    }
    if resolved_rot13:
        result["options_name"] = ROT13_OPTIONS
    return result


def invoke_cipher(name):
    """_M_invoke 0x5ff7120: find ':' in the name, build
    ROT13BlockCipherOptions, create the ROT13 cipher.  A bad
    substring throws out_of_range (basic_string::substr)."""
    _exact_str(name, "name")
    pos = name.find(":")
    if pos < 0:
        raise ValueError("basic_string::substr: __pos > this->size()")
    return {
        "cipher": "ROT13BlockCipher",
        "options_name": ROT13_OPTIONS,
        "colon_pos": pos,
    }


# --- ObjectLibrary / ObjectRegistry -------------------------------------

class ObjectLibrary:
    """The 'encryption' library block: 0x10-byte control-block
    header + 0x80-byte object; control-block vtable 0x64d00f0,
    counts 0x100000001, version float 1.0, SSO name string."""

    def __init__(self, name=LIBRARY_NAME):
        _exact_str(name, "name")
        self.name = name
        self.version = LIBRARY_VERSION
        self.counts = LIBRARY_COUNTS
        self.control_block_vtable = LIBRARY_VTABLE
        self.typeinfo = LIBRARY_TYPEINFO


class ObjectRegistry:
    """The registry the host fills: libraries vector (registry+0x00)
    under the registry mutex (registry+0x98), and the map
    name -> vector<FactoryEntry*> (registry+0x28 via find-or-insert
    0x5fd1da0).  The host runs once, on first use, through the
    pthread_once call sites."""

    def __init__(self):
        self.libraries = GrowableVector()
        self.entries = {}  # name -> GrowableVector[FactoryEntry]
        self.mutex_locked = False
        self.registered = False

    def register_library(self, name=LIBRARY_NAME):
        _exact_str(name, "name")
        library = ObjectLibrary(name)
        self.mutex_locked = True
        try:
            self.libraries.append(library)
        finally:
            self.mutex_locked = False
        return library

    def register_entry(self, name, entry):
        """The helper 0x5ff8260: lock, find-or-insert the name,
        append ONE qword (the record pointer) to that name's
        vector, unlock."""
        _exact_str(name, "name")
        _exact_obj(entry, "entry")
        self.mutex_locked = True
        try:
            vec = self.entries.get(name)
            if vec is None:
                vec = GrowableVector()
                self.entries[name] = vec
            vec.append(entry)
        finally:
            self.mutex_locked = False
        return entry

    def find_factory(self, name):
        """Return the entry vector for a map key (empty when absent)."""
        _exact_str(name, "name")
        vec = self.entries.get(name)
        return list(vec) if vec is not None else []

    def lookup_block_cipher(self, name):
        """The virtual call inside invoke_e0: resolve the cipher
        named by the query through the registered BlockCipher
        entries; returns the first matching entry's cipher."""
        _exact_str(name, "name")
        for entry in self.find_factory("BlockCipher"):
            if entry.matches(name):
                return entry.create(name, self)
        return None

    def create(self, name, query):
        """Create through the first entry under `name` whose
        pattern matches `query`."""
        _exact_str(name, "name")
        _exact_str(query, "query")
        for entry in self.find_factory(name):
            if entry.matches(query):
                return entry.create(query, self)
        return None


def register_encryption_builtins(registry=None):
    """The host 0x5ff88c0 end-to-end: the 'encryption' library plus
    its three factory entries, in registration order."""
    if registry is not None:
        _exact_obj(registry, "registry")
    registry = registry if registry is not None else ObjectRegistry()
    registry.register_library()
    registry.register_entry(
        "EncryptionProvider",
        FactoryEntry("EncryptionProvider",
                     PatternEntry("CTR", [("://test", 2)]), "E_"))
    registry.register_entry(
        "EncryptionProvider",
        FactoryEntry("EncryptionProvider",
                     PatternEntry("1://test", []), "E0"))
    registry.register_entry(
        "BlockCipher",
        FactoryEntry("BlockCipher",
                     PatternEntry("ROT13", [(":", 3)]), "Cipher"))
    registry.registered = True
    return registry
