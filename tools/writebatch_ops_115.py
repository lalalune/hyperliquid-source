"""Model of node #115's six timestamp-guarded WriteBatch operations.

Reconstruction of the pipeline pinned by
research/work-items/RE-001-writebatch-ops-115/ (RE-001):

  wrapper (timestamp guard 0x5d58810, PR #3202)
    -> implementation (builds a rocksdb::WriteBatch on the stack)
    -> middle callee (a WriteBatch vtable function: resolves the
       column family, validates, appends one record)
    -> virtual slot 0xe0 on the rsi-object (the DB write dispatch)
    -> batch destructor

The six operations are Put, PutEntity, Delete, SingleDelete,
DeleteRange and Merge. Each appends exactly one record to the
batch rep_ string. A record is:

  [type byte][varint32 column-family id, only when cf_id != 0]
  [varint32 key length][key bytes + ts_size NUL bytes]
  [varint32 value length][value bytes]   (Put, Merge, PutEntity only)

The key bytes carry a timestamp suffix: when the column
family's timestamp size is nonzero, the middle builds a
zero-filled string of that size and the inner appender
writes the key as key bytes followed by ts_size NUL bytes.
When the timestamp size is 0, the middle calls the tail
callee instead, which writes the same record type with the
plain key. PutEntity never takes a timestamp: its middle
returns InvalidArgument when the timestamp size is nonzero,
and its inner is the plain-key path.

Record types (rocksdb ValueType), default-CF / with-CF:
  Put          0x01 / 0x05    Delete       0x00 / 0x04
  SingleDelete 0x07 / 0x08    Merge        0x02 / 0x06
  DeleteRange  0x0f / 0x0e    PutEntity    0x16 / 0x17

A fresh batch rep_ is 12 NUL bytes: an 8-byte sequence number
(0) followed by a 4-byte record count (0). Each appended record
bumps the count by one and sets one flag bit in the batch's
+0x24 word: Put 0x2, Delete 0x4, SingleDelete 0x8, Merge 0x10,
DeleteRange 0x200, PutEntity 0x1000.

Status is the 16-byte layout pinned by PR #3202: code at +0x00
(u16), subcode at +0x02 (u32), message pointer at +0x08.
Codes used here: 0 OK, 3 NotSupported, 4 InvalidArgument.

Error paths pinned from the binary:
  * guard non-OK: the wrapper copies the guard Status into out
    (message deep-copied with the strdup helper 0x61cf610) and
    returns without calling the implementation.
  * Merge, merge operator missing: the wrapper returns
    NotSupported "Provide a merge_operator when opening DB".
  * middle, CF resolution code != 0: the resolution Status is
    propagated into out.
  * PutEntity, no column-family handle (rdx == 0):
    InvalidArgument "Cannot call this method without a column
    family handle".
  * PutEntity, CF timestamp size != 0:
    InvalidArgument "Cannot call this method on column family
    enabling timestamp".
  * CF resolution, default-CF timestamp size mismatch:
    InvalidArgument "Default cf timestamp size mismatch".
  * PutEntity, key too large / entity too large:
    InvalidArgument "key is too large" /
    "wide column entity is too large". Both thresholds are
    pinned at 0xFFFFFFFF: the inner compares the key Slice
    length (parts array +0x08) against 0xffffffff, and the
    entity size computed by 0x5fb4f60 against 0xffffffff.

Unknowns (recorded, not modelled): what the virtual slot 0xe0
dispatch does with the batch (the model records the dispatch
call: the DB object, the batch rep_ and the operation); the
full internals of the five tail callees (0x5fbed30, 0x5fbfc20,
0x5fc0910, 0x5fc1600, 0x5fc24f0) — their record-type bytes are
pinned (same as the inners) but their length-encoding, count
bump and hash epilogue are not resolved, so the model treats
the tail path as the same record shape with the plain key;
the exact entity-size computation behind 0x5fb4f60 (the model
uses key length + value length as its documented
approximation); the exact object identities behind the
wrapper/impl argument slots (arg0 = out Status*, arg1 = the
rsi-object, arg2 = the rdx-object, arg3/arg4/arg5 = op
arguments); the batch's post-append hash-combine epilogue.
"""

# Operation table: name -> (vtable slot, type byte default CF,
# type byte with CF, flag bit in batch +0x24, inner appender).
# Slots are counted from the vtable pointer 0x64cd498 (slot 0
# = the destructor); they are the RELATIVE relocation offsets
# (reloc vaddr - 0x64cd498) / 8, verified by census.py.
OPS = {
    "put": (2, 0x01, 0x05, 0x0002, 0x5FBF0B0),
    "putentity": (7, 0x16, 0x17, 0x1000, 0x5FC46C0),
    "delete": (13, 0x00, 0x04, 0x0004, 0x5FBFF40),
    "singledelete": (18, 0x07, 0x08, 0x0008, 0x5FC0C30),
    "deleterange": (23, 0x0F, 0x0E, 0x0200, 0x5FC1980),
    "merge": (8, 0x02, 0x06, 0x0010, 0x5FC3B00),
}

# WriteBatch vtable (rocksdb::WriteBatch), from the RELATIVE
# relocations at 0x64cd498..: slot -> function address.
VTABLE = {
    2: 0x5FBF5D0, 7: 0x5FC4DB0, 8: 0x5FC4020, 13: 0x5FC0320,
    18: 0x5FC1010, 23: 0x5FC1E60,
}
VTABLE_ADDR = 0x64CD498
TYPEINFO_NAME = "rocksdb::WriteBatch"

OK = 0
NOT_SUPPORTED = 3
INVALID_ARGUMENT = 4

MERGE_OPERATOR_MSG = "Provide a merge_operator when opening DB"
NO_CF_HANDLE_MSG = "Cannot call this method without a column family handle"
CF_TIMESTAMP_MSG = "Cannot call this method on column family enabling timestamp"
TS_MISMATCH_MSG = "Default cf timestamp size mismatch"
KEY_TOO_LARGE_MSG = "key is too large"
ENTITY_TOO_LARGE_MSG = "wide column entity is too large"

# The guard message, pinned by PR #3202.
GUARD_MSG_PREFIX = "cannot call this method on column family "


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
    _exact_str(CF_TIMESTAMP_MSG, "cf timestamp msg")
    _exact_str(ENTITY_TOO_LARGE_MSG, "entity too large msg")
    _exact_str(GUARD_MSG_PREFIX, "guard msg prefix")
    _exact_int(INVALID_ARGUMENT, "invalid argument", 1 << 512, -(1 << 512))
    _exact_str(KEY_TOO_LARGE_MSG, "key too large msg")
    _exact_str(MERGE_OPERATOR_MSG, "merge operator msg")
    _exact_int(NOT_SUPPORTED, "not supported", 1 << 512, -(1 << 512))
    _exact_str(NO_CF_HANDLE_MSG, "no cf handle msg")
    _exact_int(OK, "ok", 1 << 512, -(1 << 512))
    _exact_dict(OPS, "ops")
    _exact_pinned(OPS, "ops")
    _exact_str(TS_MISMATCH_MSG, "ts mismatch msg")
    _exact_str(TYPEINFO_NAME, "typeinfo name")
    _exact_dict(VTABLE, "vtable")
    _exact_pinned(VTABLE, "vtable")
    _exact_int(VTABLE_ADDR, "vtable addr", 1 << 512, -(1 << 512))

def _exact(value, mask, label):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    _exact_str(label, "label")
    if type(value) is not int:
        raise ValueError(label + " must be an integer")
    return value & mask


def _ts_size(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if type(value) is not int or value < 0:
        raise ValueError("timestamp size must be a non-negative integer")
    return value & ((1 << 64) - 1)


class Status:
    """A 16-byte rocksdb Status: code +0x00, subcode +0x02,
    message pointer +0x08."""

    def __init__(self, code=OK, subcode=0, message=None):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        _exact_int(subcode, "subcode", 1 << 512, -(1 << 512))
        if message is not None:
            _exact_str(message, "message")
        self.code = code
        self.subcode = subcode
        self.message = message

    @property
    def ok(self):
        return _exact(self.code, 0xFFFF, "status code") == OK

    def to_bytes(self, msg_ptr=0):
        """The 16-byte layout: code u16 at +0x00, subcode u32 at
        +0x02, two zero bytes at +0x06..+0x07, message pointer
        at +0x08. msg_ptr is caller-supplied: the model does not
        invent heap addresses."""
        _exact_int(msg_ptr, "msg_ptr", 1 << 512, -(1 << 512))
        import struct
        return struct.pack("<H", _exact(self.code, 0xFFFF, "status code")) \
            + struct.pack("<I", _exact(self.subcode, 0xFFFFFFFF,
                                       "status subcode")) \
            + b"\x00\x00" \
            + struct.pack("<Q", _exact(msg_ptr, (1 << 64) - 1,
                                       "message pointer"))

    def __repr__(self):
        return "Status(code=%d, subcode=%d, message=%r)" % (
            self.code, self.subcode, self.message)


def put_varint32(value):
    """RocksDB PutVarint32: little-endian base-128."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _exact(value, 0xFFFFFFFF, "varint32 value")
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


class WriteBatch:
    """A rocksdb::WriteBatch as the binary builds it: rep_ starts
    as 12 NUL bytes (sequence 0, count 0); +0x24 is the flag word."""

    def __init__(self):
        self.rep = bytearray(12)
        self.flags = 0

    @property
    def sequence(self):
        import struct
        return struct.unpack_from("<Q", self.rep, 0)[0]

    @property
    def count(self):
        import struct
        return struct.unpack_from("<I", self.rep, 8)[0]

    def _bump_count(self):
        import struct
        struct.pack_into("<I", self.rep, 8,
                         (self.count + 1) & 0xFFFFFFFF)

    def append_record(self, op, cf_id, key, value=None, ts_size=0):
        """Append one record for op. value is required for put,
        merge and putentity; ignored for delete, singledelete
        and deleterange (which take a second key instead).
        ts_size is the column family's timestamp size: nonzero
        means the inner appender wrote the key with a
        zero-filled timestamp suffix of that length; zero means
        the tail callee wrote the record with the plain key.
        Returns (record bytes, path) where path is "inner" or
        "tail"."""
        _exact_str(op, "op")
        _exact_int(cf_id, "cf_id", 1 << 512, -(1 << 512))
        _exact_image_data(key, "key")
        if value is not None:
            _exact_image_data(value, "value")
        _exact_int(ts_size, "ts_size", 1 << 512, -(1 << 512))
        _slot, type_default, type_cf, flag, _inner = OPS[op]
        cf_id = _exact(cf_id, 0xFFFFFFFF, "column-family id")
        ts_size = _ts_size(ts_size)
        if op == "putentity" or ts_size > 0:
            path = "inner"
        else:
            path = "tail"
        record_key = key + b"\x00" * ts_size
        record = bytearray()
        record.append(type_cf if cf_id != 0 else type_default)
        if cf_id != 0:
            record += put_varint32(cf_id)
        record += put_varint32(len(record_key))
        record += record_key
        if value is not None:
            record += put_varint32(len(value))
            record += value
        self.rep += record
        self._bump_count()
        self.flags |= flag
        return bytes(record), path


def check_putentity_sizes(key_len, entity_len):
    """The PutEntity inner's size checks, pinned from the
    binary: key length > 0xFFFFFFFF -> "key is too large";
    entity size > 0xFFFFFFFF -> "wide column entity is too
    large". The binary computes the entity size via 0x5fb4f60
    (not resolved here); the caller supplies it, modelled as
    key length + value length. Returns a Status, or None when
    both sizes are within bounds."""
    _exact_int(key_len, "key_len", 1 << 512, -(1 << 512))
    _exact_int(entity_len, "entity_len", 1 << 512, -(1 << 512))
    if _exact(key_len, (1 << 64) - 1, "key length") > 0xFFFFFFFF:
        return Status(INVALID_ARGUMENT, message=KEY_TOO_LARGE_MSG)
    if _exact(entity_len, (1 << 64) - 1, "entity size") > 0xFFFFFFFF:
        return Status(INVALID_ARGUMENT, message=ENTITY_TOO_LARGE_MSG)
    return None


class CfResolve:
    """The column-family resolution record 0x5fbbc90 fills:
    timestamp size at +0x00, CF id (dword) at +0x08, Status
    code at +0x10, subcode bytes at +0x11..+0x15, message at
    +0x18."""

    def __init__(self, ts_size=0, cf_id=0, code=OK, message=None):
        _exact_int(ts_size, "ts_size", 1 << 512, -(1 << 512))
        _exact_int(cf_id, "cf_id", 1 << 512, -(1 << 512))
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        if message is not None:
            _exact_str(message, "message")
        self.ts_size = ts_size
        self.cf_id = cf_id
        self.code = code
        self.message = message

    @property
    def ok(self):
        return _exact(self.code, 0xFF, "resolve code") == OK


def run_operation(op, guard_status, resolve, key, value=None,
                  merge_operator_present=True, dispatch=None):
    """Run one wrapper->impl->middle->dispatch pipeline.

    guard_status: the Status the timestamp guard returned.
    resolve: the CfResolve record for the column family; its
      ts_size decides the append path (0 -> tail callee,
      nonzero -> inner appender with a zero timestamp suffix;
      PutEntity errors instead when nonzero).
    dispatch: optional callable(db_object, batch, op) standing in
      for the virtual slot 0xe0 call; it must return a Status.
    Returns (Status, WriteBatch or None, dispatch record or None,
    path or None) where path is "inner" or "tail".
    """
    _exact_str(op, "op")
    _exact_obj(guard_status, "guard_status")
    if resolve is not None:
        _exact_obj(resolve, "resolve")
    _exact_image_data(key, "key")
    if value is not None:
        _exact_image_data(value, "value")
    _exact_bool(merge_operator_present, "merge_operator_present")
    if dispatch is not None:
        _exact_callable(dispatch, "dispatch")
    _exact_tables()
    out = Status()
    if not guard_status.ok:
        # Wrapper: copy the guard Status (message deep-copied).
        out.code = _exact(guard_status.code, 0xFFFF, "status code")
        out.subcode = _exact(guard_status.subcode, 0xFFFFFFFF,
                             "status subcode")
        out.message = guard_status.message
        return out, None, None, None
    if op == "merge" and not merge_operator_present:
        # Merge wrapper's second gate (slot 0x30 + +0x5c8 null).
        out.code = NOT_SUPPORTED
        out.message = MERGE_OPERATOR_MSG
        return out, None, None, None
    if op == "putentity" and resolve is None:
        out.code = INVALID_ARGUMENT
        out.message = NO_CF_HANDLE_MSG
        return out, None, None, None
    if not resolve.ok:
        out.code = _exact(resolve.code, 0xFF, "resolve code")
        out.message = resolve.message
        return out, None, None, None
    if op == "putentity" and _exact(resolve.ts_size, (1 << 64) - 1,
                                    "timestamp size") != 0:
        out.code = INVALID_ARGUMENT
        out.message = CF_TIMESTAMP_MSG
        return out, None, None, None
    batch = WriteBatch()
    if op == "putentity":
        size_error = check_putentity_sizes(
            len(key), len(key) + (len(value) if value is not None else 0))
        if size_error is not None:
            return size_error, batch, None, None
    _record, path = batch.append_record(
        op, resolve.cf_id, key, value, ts_size=resolve.ts_size)
    record = None
    if dispatch is not None:
        record = dispatch("db-object", batch, op)
    return out, batch, record, path
