"""Model of node #115's timestamp-gated SliceParts WriteBatch operations.

Reconstruction of the pipeline pinned by
research/work-items/RE-001-ts-gate-ops-115/ (RE-001):

  wrapper (timestamp-size gate 0x5e882b0)
    -> implementation (builds a rocksdb::WriteBatch on the stack)
    -> middle callee (a WriteBatch vtable function: resolves the
       column family, validates the timestamp slice, appends one
       record built from Slice parts)
    -> virtual slot 0xe0 on the rsi-object (the DB write dispatch)
    -> batch destructor

The five operations are Put, Delete, SingleDelete, DeleteRange
and Merge. They are the timestamp-enabled counterparts of the
six operations in PR #3209: where #3209's guard 0x5d58810
rejects a column family that ENABLES timestamp, this gate
0x5e882b0 rejects one that does NOT enable it (or whose size
mismatches the caller's). Each operation appends exactly one
record to the batch rep_ string, built from Slice parts:

  Put / Merge:    key parts [key1, timestamp], value parts [value]
  Delete / SingleDelete: key parts [key1, timestamp]
  DeleteRange:    key parts [key1, timestamp],
                  end-key parts [end1, timestamp]

The timestamp slice's length must equal the column family's
timestamp size (checked twice: by the gate against the
caller's slice, and by the middle's resolver 0x5fb6910).
A record is:

  [type byte][varint32 column-family id, only when cf_id != 0]
  [varint32 key length][key-part bytes]
  [varint32 value length][value bytes]   (Put, Merge only;
   DeleteRange carries an end key instead of a value)

Record types (rocksdb ValueType), default-CF / with-CF:
  Put          0x01 / 0x05    Delete       0x00 / 0x04
  SingleDelete 0x07 / 0x08    Merge        0x02 / 0x06
  DeleteRange  0x0f / 0x0e

A fresh batch rep_ is 12 NUL bytes: an 8-byte sequence number
(0) followed by a 4-byte record count (0). The implementations
pass the resolved timestamp size into the constructor, stored
at batch+0x38; the middles set batch+0x22 = 1. (Contrast
PR #3209: its implementations passed ts_size 0 and its
middles set batch+0x21/+0x22 = 0x0101.)

Status is the 16-byte layout pinned by PR #3202: code at +0x00
(u16), subcode at +0x02 (u32), message pointer at +0x08.
Codes used here: 0 OK, 4 InvalidArgument.

Error paths pinned from the binary:
  * gate, factory null:
    InvalidArgument "column family handle cannot be null".
  * gate, resolved timestamp size 0:
    InvalidArgument "cannot call this method on column family
    <name> that does not enable timestamp".
  * gate, size mismatch:
    InvalidArgument "Timestamp sizes mismatch: expect <cf size>,
    <caller size> given".
  * gate, flag != 0 and the low-watermark string is non-empty
    and the resolved object's slot 0xc8 is not the always-OK
    stub 0x5d48400 and that slot returns < 0:
    InvalidArgument "Read timestamp: <hex(ts)> is smaller than
    full_history_ts_low: <hex(low)>". The hex is UPPERCASE.
    No in-binary caller passes a nonzero flag (all five
    wrappers xor ecx first), so this branch is modelled from
    the gate disassembly only.
  * resolver 0x5fb6910, cf_obj null:
    InvalidArgument "column family handle cannot be null".
  * resolver, *(P+0x28) == 0: InvalidArgument "timestamp disabled".
  * resolver, size mismatch:
    InvalidArgument "timestamp size mismatch".
  * middle, resolver code != 0: the resolver Status is
    propagated into out.

Unknowns (recorded, not modelled): what the virtual slot 0xe0
dispatch does with the batch (the model records the dispatch
call: the DB object, the batch rep_ and the operation); the
full internals of the five inner appenders (their record-type
bytes are pinned, but the length-encoding, count bump and hash
epilogue are not resolved, so the model treats the inner as
appending the pinned record shape); the exact object
identities behind the wrapper/impl argument slots; which
concrete column-family names occur at runtime.
"""

OK = 0
NOT_SUPPORTED = 3
INVALID_ARGUMENT = 4

NO_CF_HANDLE_MSG = "column family handle cannot be null"
NO_TIMESTAMP_PREFIX = "cannot call this method on column family "
NO_TIMESTAMP_SUFFIX = " that does not enable timestamp"
TS_MISMATCH_PREFIX = "Timestamp sizes mismatch: expect "
TS_DISABLED_MSG = "timestamp disabled"
TS_SIZE_MISMATCH_MSG = "timestamp size mismatch"
READ_TS_PREFIX = "Read timestamp: "
READ_TS_SUFFIX = " is smaller than full_history_ts_low: "

OPS = ("put", "delete", "singledelete", "deleterange", "merge")

# WriteBatch vtable slots (base 0x64cd498, slot 0 = destructor).
VTABLE_ADDR = 0x64CD498
TYPEINFO_NAME = "rocksdb::WriteBatch"
MIDDLE_SLOTS = {"put": 4, "delete": 15, "singledelete": 20,
                "deleterange": 25, "merge": 10}
# Record types (rocksdb ValueType): (default-CF, with-CF).
RECORD_TYPES = {"put": (0x01, 0x05), "delete": (0x00, 0x04),
                "singledelete": (0x07, 0x08),
                "deleterange": (0x0F, 0x0E), "merge": (0x02, 0x06)}
# The always-OK stub the gate compares slot 0xc8 against.
OK_STUB = 0x5D48400

# Gate / resolver / middle / implementation addresses.
GATE = 0x5E882B0
RESOLVER = 0x5FB6910
HEX_HELPER = 0x61C7E30
NIBBLE = 0x61C7DA0
STATUS_BUILDER = 0x61CF670
DEFAULT_GETTER = 0x5D48510
WRAPPERS = {"put": 0x5E94800, "delete": 0x5E95040,
            "singledelete": 0x5E95560, "deleterange": 0x5E95AC0,
            "merge": 0x5E960A0}
IMPLS = {"put": 0x5E94690, "delete": 0x5E94EE0,
         "singledelete": 0x5E95400, "deleterange": 0x5E95950,
         "merge": 0x5E95F30}
MIDDLES = {"put": 0x5FBF7D0, "delete": 0x5FC04F0,
           "singledelete": 0x5FC11E0, "deleterange": 0x5FC2080,
           "merge": 0x5FC4220}
INNERS = {"put": 0x5FBF0B0, "delete": 0x5FBFF40,
          "singledelete": 0x5FC0C30, "deleterange": 0x5FC1980,
          "merge": 0x5FC3B00}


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
    _exact_int(DEFAULT_GETTER, "default getter", 1 << 512, -(1 << 512))
    _exact_int(GATE, "gate", 1 << 512, -(1 << 512))
    _exact_int(HEX_HELPER, "hex helper", 1 << 512, -(1 << 512))
    _exact_dict(IMPLS, "impls")
    _exact_pinned(IMPLS, "impls")
    _exact_dict(INNERS, "inners")
    _exact_pinned(INNERS, "inners")
    _exact_int(INVALID_ARGUMENT, "invalid argument", 1 << 512, -(1 << 512))
    _exact_dict(MIDDLES, "middles")
    _exact_pinned(MIDDLES, "middles")
    _exact_dict(MIDDLE_SLOTS, "middle slots")
    _exact_pinned(MIDDLE_SLOTS, "middle slots")
    _exact_int(NIBBLE, "nibble", 1 << 512, -(1 << 512))
    _exact_int(NOT_SUPPORTED, "not supported", 1 << 512, -(1 << 512))
    _exact_str(NO_CF_HANDLE_MSG, "no cf handle msg")
    _exact_str(NO_TIMESTAMP_PREFIX, "no timestamp prefix")
    _exact_str(NO_TIMESTAMP_SUFFIX, "no timestamp suffix")
    _exact_int(OK, "ok", 1 << 512, -(1 << 512))
    _exact_int(OK_STUB, "ok stub", 1 << 512, -(1 << 512))
    _exact_tuple(OPS, "ops")
    _exact_pinned(OPS, "ops")
    _exact_str(READ_TS_PREFIX, "read ts prefix")
    _exact_str(READ_TS_SUFFIX, "read ts suffix")
    _exact_dict(RECORD_TYPES, "record types")
    _exact_pinned(RECORD_TYPES, "record types")
    _exact_int(RESOLVER, "resolver", 1 << 512, -(1 << 512))
    _exact_int(STATUS_BUILDER, "status builder", 1 << 512, -(1 << 512))
    _exact_str(TS_DISABLED_MSG, "ts disabled msg")
    _exact_str(TS_MISMATCH_PREFIX, "ts mismatch prefix")
    _exact_str(TS_SIZE_MISMATCH_MSG, "ts size mismatch msg")
    _exact_str(TYPEINFO_NAME, "typeinfo name")
    _exact_int(VTABLE_ADDR, "vtable addr", 1 << 512, -(1 << 512))
    _exact_dict(WRAPPERS, "wrappers")
    _exact_pinned(WRAPPERS, "wrappers")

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
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact byte buffer")
    _exact_str(name, "name")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, memoryview):
        try:
            return value.cast("B").tobytes()
        except (TypeError, ValueError):
            raise ValueError("%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)


def _ts_size(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    # Timestamp size is a size_t count at +0x28.
    if type(value) is not int or value < 0:
        raise ValueError("timestamp size must be an exact count")
    return value & ((1 << 64) - 1)


def _exact_op(op):
    _exact_str(op, "op")
    # The operation is one of the five pinned names. Membership
    # alone is shape-blind: a str subclass spelling "put" aliases
    # the pinned op (and is recorded as-is in dispatches), and an
    # unhashable spelling raises TypeError instead of the model's
    # ValueError.
    if type(op) is not str or op not in RECORD_TYPES:
        raise ValueError("unknown operation %r" % (op,))
    return op


def _slice_data(value, name):
    _exact_obj(value, "value")
    _exact_str(name, "name")
    # A Slice is the {ptr, len} view itself: exact type, read
    # once into a snapshot. A subclass could override __len__ or
    # make .data a property, so the gate/resolver length check
    # and the bytes actually appended could disagree.
    if type(value) is not Slice:
        raise ValueError("%s must be an exact Slice" % name)
    return _bytes(value.data, name)


class Status:
    """The 16-byte Status: code u16 +0x00, subcode u32 +0x02,
    message pointer +0x08 (modelled as a str or None)."""

    def __init__(self, code=OK, subcode=0, message=None):
        if type(code) is bool or type(code) is float or (isinstance(code, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(code) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("code must be exact")
        _exact_int(subcode, "subcode", 1 << 512, -(1 << 512))
        if message is not None:
            _exact_str(message, "message")
        self.code = _exact(code, "status code", 0xFFFF)
        self.subcode = _exact(subcode, "status subcode", 0xFFFFFFFF)
        self.message = (None if message is None
                        else _text(message, "status message"))

    def ok(self):
        return _exact(self.code, "status code", 0xFFFF) == OK

    def copy(self):
        # The wrappers deep-copy a failure message (strdup helper).
        return Status(self.code, self.subcode,
                      None if self.message is None
                      else _text(self.message, "status message"))

    def __repr__(self):
        return "Status(code=%d, subcode=%d, message=%r)" % (
            self.code, self.subcode, self.message)


def invalid_argument(message):
    _exact_str(message, "message")
    return Status(INVALID_ARGUMENT, 0, _text(message, "message"))


class Slice:
    """A {ptr, len} view; the model holds the bytes directly."""

    def __init__(self, data=b""):
        if type(data) not in (bytes, bytearray, memoryview):
            raise ValueError("data must be an exact byte buffer")
        self.data = _bytes(data, "slice data")

    def __len__(self):
        return len(self.data)

    def __repr__(self):
        return "Slice(%r)" % self.data


def nibble(value):
    """The 0x61c7da0 helper: 0-9 -> '0'+n, else 'A'+n-10."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if type(value) is not int or not 0 <= value <= 15:
        raise ValueError("nibble out of range: %r" % (value,))
    if value <= 9:
        return chr(ord("0") + value)
    return chr(ord("A") + value - 10)


def hex_or_copy(data, hex_flag):
    """The 0x61c7e30 helper: hex_flag 0 copies the bytes
    verbatim; nonzero returns UPPERCASE hex, high nibble first."""
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact byte buffer")
    _exact_int(hex_flag, "hex_flag", 1 << 512, -(1 << 512))
    data = _bytes(data, "hex data")
    if type(hex_flag) is bool:
        hex_flag = int(hex_flag)
    if _exact(hex_flag, "hex flag", 0xFF) == 0:
        return data
    out = []
    for byte in data:
        out.append(nibble(byte >> 4))
        out.append(nibble(byte & 0xF))
    return "".join(out).encode("ascii")


class Resolved:
    """The object factory slot 0x28 returns: +0x28 is the
    column family's timestamp size (0 = timestamp disabled),
    and slot 0xc8 is the read-timestamp validator (the
    always-OK stub 0x5d48400, or a callable)."""

    def __init__(self, ts_size, slot_c8=OK_STUB):
        _exact_int(ts_size, "ts_size", 1 << 512, -(1 << 512))
        if not callable(slot_c8):
            _exact_int(slot_c8, "slot_c8", 1 << 512, -(1 << 512))
        self.ts_size = _ts_size(ts_size)
        if not callable(slot_c8):
            slot_c8 = _exact(slot_c8, "slot 0xc8")
        self.slot_c8 = slot_c8


class Factory:
    """The factory object behind the gate/impl calls:
    slot 0x28 resolves the column family, slot 0x10 names it,
    slot 0x30 yields the low-watermark string, slot 0x3e8 is
    the default getter whose slot 0x28 gives the default
    timestamp size."""

    def __init__(self, resolved, name="", low=b"",
                 default_ts_size=None):
        _exact_obj(resolved, "resolved")
        _exact_str(name, "name")
        if type(low) not in (bytes, bytearray, memoryview):
            raise ValueError("low must be an exact byte buffer")
        if default_ts_size is not None:
            _exact_int(default_ts_size, "default_ts_size", 1 << 512, -(1 << 512))
        if not isinstance(resolved, Resolved):
            raise ValueError("resolved must be a Resolved object")
        self.resolved = resolved
        self.name = _text(name, "column family name")
        self.low = _bytes(low, "low watermark")
        self.default_ts_size = _ts_size(
            resolved.ts_size if default_ts_size is None
            else default_ts_size)

    def describe(self):
        if not isinstance(self.resolved, Resolved):
            raise ValueError("resolved must be a Resolved object")
        _ts_size(self.resolved.ts_size)
        return self.resolved

    def cf_name(self):
        return _text(self.name, "column family name")

    def low_string(self):
        return _bytes(self.low, "low watermark")


class CfObj:
    """The column-family object behind the resolver and the
    middles: slot 0x28 gives P with +0x28 the timestamp size,
    slot 0x18 returns the CF id."""

    def __init__(self, ts_size, cf_id=0):
        _exact_int(ts_size, "ts_size", 1 << 512, -(1 << 512))
        _exact_int(cf_id, "cf_id", 1 << 512, -(1 << 512))
        self.ts_size = _ts_size(ts_size)
        self.cf_id = _cf_id(cf_id)

    def describe(self):
        _ts_size(self.ts_size)
        return self

    def cf_id_of(self):
        return _cf_id(self.cf_id)


def gate(factory, ts_slice, flag):
    """The gate 0x5e882b0(out, factory, ts_slice, flag)."""
    if type(factory) is bool or type(factory) is float or (isinstance(factory, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(factory) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("factory must be exact")
    if type(ts_slice) is bool or type(ts_slice) is float or (isinstance(ts_slice, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ts_slice) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("ts_slice must be exact")
    if type(flag) is bool:
        raise ValueError("flag must be an exact integer flag")
    if factory is None:
        return invalid_argument(NO_CF_HANDLE_MSG)
    if not isinstance(factory, Factory):
        raise ValueError("gate needs a Factory and a timestamp Slice")
    resolved = factory.describe()
    ts = _ts_size(resolved.ts_size)
    if ts == 0:
        return invalid_argument(
            NO_TIMESTAMP_PREFIX + factory.cf_name() +
            NO_TIMESTAMP_SUFFIX)
    ts_data = _slice_data(ts_slice, "timestamp slice")
    if ts != len(ts_data):
        return invalid_argument(
            "%s%d, %d given" % (TS_MISMATCH_PREFIX, ts, len(ts_data)))
    if type(flag) is bool:
        flag = int(flag)
    flag = _exact(flag, "gate flag", 0xFF)
    if not flag:
        return Status()
    low = factory.low_string()
    if len(low) == 0:
        return Status()
    slot = resolved.slot_c8
    if not callable(slot):
        if _exact(slot, "slot 0xc8") == OK_STUB:
            return Status()
        raise ValueError("slot 0xc8 must be callable or the OK stub")
    result = slot(resolved, ts_slice, low)
    if type(result) is not int:
        raise ValueError("validator must return an exact integer")
    # 0x5e88d43 tests EAX, then jns checks bit 31.
    if (result & 0x80000000) == 0:
        return Status()
    return invalid_argument(
        READ_TS_PREFIX + hex_or_copy(ts_data, 1).decode("ascii") +
        READ_TS_SUFFIX + hex_or_copy(low, 1).decode("ascii"))


def resolve(cf_obj, ts_slice):
    """The resolver 0x5fb6910(out, cf_obj, ts_slice)."""
    if type(cf_obj) is bool or type(cf_obj) is float or (isinstance(cf_obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cf_obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("cf_obj must be exact")
    if type(ts_slice) is bool or type(ts_slice) is float or (isinstance(ts_slice, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ts_slice) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("ts_slice must be exact")
    if cf_obj is None:
        return invalid_argument(NO_CF_HANDLE_MSG)
    if not isinstance(cf_obj, CfObj):
        raise ValueError("resolver needs a CfObj and a timestamp Slice")
    resolved = cf_obj.describe()
    ts = _ts_size(resolved.ts_size)
    if ts == 0:
        return invalid_argument(TS_DISABLED_MSG)
    ts_data = _slice_data(ts_slice, "timestamp slice")
    if ts != len(ts_data):
        return invalid_argument(TS_SIZE_MISMATCH_MSG)
    return Status()


def _cf_id(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    # A cf id is an unsigned dword argument, not a stored field:
    # negative spellings refuse instead of wrapping huge.
    if type(value) is int and value < 0:
        raise ValueError("column family id must not be negative")
    return _exact(value, "column family id", 0xFFFFFFFF)


def put_varint32(value):
    """Unsigned LEB128, as the inner appenders encode lengths."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if type(value) is int and value < 0:
        raise ValueError("varint32 of negative value")
    value = _exact(value, "varint32 value", 0xFFFFFFFF)
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


class WriteBatch:
    """A rocksdb::WriteBatch as the implementations build it:
    rep_ starts as 12 NUL bytes, +0x38 holds the timestamp
    size, +0x22 is set to 1 by the middles, +0x24 is the
    flags word (not modelled per-op here; the record append
    is modelled in append_record)."""

    def __init__(self, ts_size=0, protector=None):
        _exact_int(ts_size, "ts_size", 1 << 512, -(1 << 512))
        if protector is not None:
            _exact_obj(protector, "protector")
        self.rep = bytearray(b"\x00" * 12)
        self.ts_size = _ts_size(ts_size)
        self.protector = protector
        self.flag_22 = 0
        self.destroyed = False
        self.records = []

    def _live(self):
        if type(self.destroyed) is not bool:
            raise ValueError("batch destroyed flag must be exact")
        if self.destroyed:
            raise ValueError("batch already destroyed")
        return self

    def _rep(self):
        if type(self.rep) is not bytearray or len(self.rep) < 12:
            raise ValueError("batch rep must hold the 12-byte header")
        return self.rep

    def sequence(self):
        return int.from_bytes(self._rep()[0:8], "little")

    def count(self):
        return int.from_bytes(self._rep()[8:12], "little")

    def append_record(self, op, cf_id, key_parts, value_parts=None,
                      end_parts=None):
        """The inner appender's pinned record shape (the
        length-encoding, count bump and hash epilogue are the
        inner's internals; the model records the parts)."""
        _exact_str(op, "op")
        _exact_int(cf_id, "cf_id", 1 << 512, -(1 << 512))
        if type(key_parts) not in (list, tuple):
            raise ValueError("key_parts must be an exact list or tuple")
        if value_parts is not None:
            if type(value_parts) not in (list, tuple):
                raise ValueError("value_parts must be an exact list or tuple")
        if end_parts is not None:
            if type(end_parts) not in (list, tuple):
                raise ValueError("end_parts must be an exact list or tuple")
        # Op, cf id and every part validate before rep_ or the
        # record count moves.
        op = _exact_op(op)
        cf_id = _cf_id(cf_id)
        def joined(parts, name):
            # Parts are the pinned Slice-parts array: an exact
            # list/tuple of exact Slices. A dict/generator/other
            # iterable would alias the array (consuming a
            # generator, reading dict keys) instead of refusing.
            if type(parts) not in (list, tuple):
                raise ValueError("%s parts are required" % name)
            return b"".join(
                _slice_data(part, name + " part") for part in parts)
        key = joined(key_parts, "key")
        value = joined(value_parts, "value") \
            if op in ("put", "merge") else None
        end = joined(end_parts, "end key") \
            if op == "deleterange" else None
        self._live()
        self._rep()
        if type(self.records) is not list:
            raise ValueError("records must be the exact record list")
        default, with_cf = RECORD_TYPES[op]
        type_byte = with_cf if cf_id != 0 else default
        record = bytearray()
        record.append(type_byte)
        if cf_id != 0:
            record += put_varint32(cf_id)
        record += put_varint32(len(key))
        record += key
        if value is not None:
            record += put_varint32(len(value))
            record += value
        elif end is not None:
            record += put_varint32(len(end))
            record += end
        self.rep += record
        self.records.append(bytes(record))
        count = (self.count() + 1) & 0xFFFFFFFF
        self.rep[8:12] = count.to_bytes(4, "little")
        return bytes(record)

    def destroy(self):
        self.destroyed = True


def middle(op, batch, cf_obj, key1, ts_slice, extra=None):
    """A SliceParts middle: resolve, set batch+0x22, read the
    CF id from slot 0x18, build the Slice-parts arrays and
    append one record to the impl's batch. Returns
    (status, record|None). extra is the value slice
    (put/merge) or the end-key slice (deleterange)."""
    _exact_str(op, "op")
    _exact_obj(batch, "batch")
    if type(cf_obj) is bool or type(cf_obj) is float or (isinstance(cf_obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cf_obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("cf_obj must be exact")
    if type(key1) is bool or type(key1) is float or (isinstance(key1, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(key1) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("key1 must be exact")
    if type(ts_slice) is bool or type(ts_slice) is float or (isinstance(ts_slice, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ts_slice) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("ts_slice must be exact")
    if extra is not None:
        if type(extra) is bool or type(extra) is float or (isinstance(extra, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(extra) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("extra must be exact")
    op = _exact_op(op)
    if not isinstance(batch, WriteBatch):
        raise ValueError("middle needs a WriteBatch and key Slice")
    batch._live()
    status = resolve(cf_obj, ts_slice)
    if not status.ok():
        return status, None
    _slice_data(key1, "key slice")
    if op in ("put", "merge", "deleterange"):
        _slice_data(extra, "extra slice")
    batch._rep()
    if type(batch.records) is not list:
        raise ValueError("records must be the exact record list")
    # All five middles store +0x22 before the +0x18 id callback.
    # Restore it only on refusal of a malformed model id.
    previous = batch.flag_22
    batch.flag_22 = 1
    try:
        cf_id = _cf_id(cf_obj.cf_id_of())
    except ValueError:
        batch.flag_22 = previous
        raise
    key_parts = [key1, ts_slice]
    if op in ("put", "merge"):
        record = batch.append_record(op, cf_id, key_parts, [extra])
    elif op == "deleterange":
        record = batch.append_record(op, cf_id, key_parts,
                                     end_parts=[extra, ts_slice])
    else:
        record = batch.append_record(op, cf_id, key_parts)
    return Status(), record


class DbStub:
    """The slot 0xe0 dispatch target: records the dispatch
    instead of performing a real DB write (the callee identity
    is not resolved from the file)."""

    def __init__(self):
        self.dispatches = []

    def write(self, out, batch, op):
        _exact_obj(out, "out")
        _exact_obj(batch, "batch")
        _exact_str(op, "op")
        op = _exact_op(op)
        if not isinstance(out, Status) \
                or not isinstance(batch, WriteBatch):
            raise ValueError("dispatch needs Status/WriteBatch/op")
        batch._live()
        if type(self.dispatches) is not list:
            raise ValueError("dispatches must be the exact list")
        self.dispatches.append(
            (op, bytes(batch._rep()), _ts_size(batch.ts_size)))
        return Status()


def run_operation(op, factory, cf_obj, ts_slice, key1, extra=None,
                  flag=0, db=None):
    """The full wrapper -> gate -> impl -> middle -> dispatch
    pipeline. Returns (out Status, batch|None, db)."""
    _exact_str(op, "op")
    if type(factory) is bool or type(factory) is float or (isinstance(factory, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(factory) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("factory must be exact")
    if type(cf_obj) is bool or type(cf_obj) is float or (isinstance(cf_obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cf_obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("cf_obj must be exact")
    if type(ts_slice) is bool or type(ts_slice) is float or (isinstance(ts_slice, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ts_slice) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("ts_slice must be exact")
    if type(key1) is bool or type(key1) is float or (isinstance(key1, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(key1) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("key1 must be exact")
    if extra is not None:
        if type(extra) is bool or type(extra) is float or (isinstance(extra, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(extra) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("extra must be exact")
    if type(flag) is bool:
        raise ValueError("flag must be an exact integer flag")
    if db is not None:
        _exact_obj(db, "db")
    _exact_tables()
    op = _exact_op(op)
    if db is None:
        db = DbStub()
    if not isinstance(db, DbStub):
        raise ValueError("db must be a DbStub")
    out = Status()
    gate_status = gate(factory, ts_slice, flag)
    if not gate_status.ok():
        return gate_status.copy(), None, db
    # Implementation: default timestamp size via slot 0x3e8
    # then slot 0x28 then *(result+0x28).
    ts_size = _ts_size(factory.default_ts_size)
    batch = WriteBatch(ts_size=ts_size,
                       protector=getattr(cf_obj, "protector", None))
    status, _record = middle(op, batch, cf_obj, key1, ts_slice, extra)
    if not status.ok():
        out = status.copy()
        batch.destroy()
        return out, batch, db
    db.write(out, batch, op)
    batch.destroy()
    return Status(), batch, db
