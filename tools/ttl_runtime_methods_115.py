"""Python model of node #115's TTL runtime methods.

Pinned from the real binary work/hl-node-115.bin (node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301)
in research/work-items/RE-001-ttl-runtime-methods-115/:

* TtlMergeOperator 0x6206610 FullMergeV2 and 0x6201c90 PartialMergeMulti:
  a TTL value is payload + a 4-byte little-endian timestamp suffix.
  Both methods strip the last 4 bytes from the existing value and
  every operand, delegate to the wrapped operator, and on success
  append the current time (low 32 bits) to the merged value.
* TtlCompactionFilter 0x6203520 Filter and 0x6203400 expiry helper:
  expired values are removed; otherwise the wrapped filter decides
  on the timestamp-stripped value, and a changed value gets its
  original timestamp re-appended.
* TtlCompactionFilterFactory 0x6202ba0 CreateCompactionFilter:
  wraps the factory's own filter in a TtlCompactionFilter.
* The Configurable slots: PrepareOptions resolves a null clock via
  0x5fcf430, ValidateOptions errors on null wrapped/clock fields,
  IsInstanceOf matches the legacy names "Merge By TTL" (merge
  operator) and "Delete By TTL" (compaction filter) as well as Name().
* FilterV2 0x5d2e4a0 / FilterV3 0x5d2f8a0 decision mapping.

The error strings carry their db_ttl_impl.cc source lines, e.g.
"[%s:36] Error: Could not remove timestamp from existing value."
"""

import struct

TS_LEN = 4
SOURCE_FILE = "utilities/ttl/db_ttl_impl.cc"

# Filter Decision values (compaction_filter.h).
KEEP = 0
REMOVE = 1
CHANGE_VALUE = 2

# CompactionFilter ValueType values.
K_VALUE = 0
K_MERGE_OPERAND = 1
K_BLOB_INDEX = 2
K_WIDE_COLUMN_ENTITY = 3

# Max std::string size guard seen at the _M_append sites.
MAX_STRING_LEN = 0x3FFFFFFFFFFFFFFF


class ClockFailure(Exception):
    """The clock's GetCurrentTime returned a non-ok Status."""


class LengthError(Exception):
    """std::string::append length guard tripped."""


class Clock:
    """A SystemClock whose GetCurrentTime can be made to fail."""

    def __init__(self, now_seconds, fail=False):
        _exact_int(now_seconds, "now_seconds", 1 << 512, -(1 << 512))
        _exact_bool(fail, "fail")
        self.now_seconds = now_seconds
        self.fail = fail

    def get_current_time(self):
        if self.fail:
            raise ClockFailure("GetCurrentTime failed")
        return self.now_seconds


class Logger:
    """Records the merge-error log calls (helper 0x5fceda0).

    Each entry is (code, message, source_file): the binary calls the
    helper with code 3, the logger, the formatted message and the
    source file literal utilities/ttl/db_ttl_impl.cc.
    """

    def __init__(self):
        self.entries = []

    def log_error(self, message):
        _exact_str(message, "message")
        self.entries.append((3, message, SOURCE_FILE))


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
    _exact_int(CHANGE_VALUE, "change value", 1 << 512, -(1 << 512))
    _exact_int(KEEP, "keep", 1 << 512, -(1 << 512))
    _exact_int(K_BLOB_INDEX, "k blob index", 1 << 512, -(1 << 512))
    _exact_int(K_MERGE_OPERAND, "k merge operand", 1 << 512, -(1 << 512))
    _exact_int(K_VALUE, "k value", 1 << 512, -(1 << 512))
    _exact_int(K_WIDE_COLUMN_ENTITY, "k wide column entity", 1 << 512, -(1 << 512))
    _exact_int(MAX_STRING_LEN, "max string len", 1 << 512, -(1 << 512))
    _exact_int(REMOVE, "remove", 1 << 512, -(1 << 512))
    _exact_str(SOURCE_FILE, "source file")
    _exact_int(TS_LEN, "ts len", 1 << 512, -(1 << 512))

def _err(line, text):
    _exact_int(line, "line", 1 << 512, -(1 << 512))
    _exact_str(text, "text")
    return "[%s:%d] Error: %s" % (SOURCE_FILE, line, text)


def strip_timestamp(value):
    """Return the payload of a TTL value (everything but the last 4 bytes)."""
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact byte buffer")
    return value[:-TS_LEN]


def read_timestamp(value):
    """Read the 4-byte little-endian timestamp suffix of a TTL value."""
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact byte buffer")
    return struct.unpack("<I", value[-TS_LEN:])[0]


def append_timestamp(value, now_seconds):
    """Append the low 32 bits of the current time to a payload."""
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact byte buffer")
    _exact_int(now_seconds, "now_seconds", 1 << 512, -(1 << 512))
    _exact_tables()
    if len(value) + TS_LEN > MAX_STRING_LEN:
        raise LengthError("basic_string::append")
    return value + struct.pack("<I", now_seconds & 0xFFFFFFFF)


def is_expired(value, ttl, clock):
    """The expiry helper 0x6203400: (uint32)(last 4 bytes) + ttl < now.

    A non-positive ttl never expires.  The 4-byte load zero-extends
    and the add is 64-bit (mov -0x4(%rdx,%rax,1),%eax; add %rbx,%rax),
    so the sum does NOT wrap at 32 bits.
    """
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact byte buffer")
    _exact_int(ttl, "ttl", 1 << 512, -(1 << 512))
    _exact_obj(clock, "clock")
    _exact_tables()
    if ttl <= 0:
        return False
    return (read_timestamp(value) + ttl) < clock.get_current_time()


class MergeResult:
    def __init__(self, ok, new_value, error=None):
        _exact_bool(ok, "ok")
        if new_value is not None:
            if type(new_value) not in (bytes, bytearray, memoryview):
                raise ValueError("new_value must be an exact byte buffer")
        if error is not None:
            _exact_str(error, "error")
        self.ok = ok
        self.new_value = new_value
        self.error = error


class WrappedMergeOperator:
    """Interface for the wrapped MergeOperator (vtable slots 19-24)."""

    def full_merge_v2(self, key, existing_value, operands):
        """Return (ok, merged_value)."""
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if existing_value is not None:
            if type(existing_value) not in (bytes, bytearray, memoryview):
                raise ValueError("existing_value must be an exact byte buffer")
        if type(operands) not in (list, tuple):
            raise ValueError("operands must be an exact list or tuple")
        raise NotImplementedError

    def partial_merge_multi(self, key, operands):
        """Return (ok, merged_value)."""
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if type(operands) not in (list, tuple):
            raise ValueError("operands must be an exact list or tuple")
        raise NotImplementedError


class PutMergeOperator(WrappedMergeOperator):
    """PutOperator-style wrapped operator: last operand wins.

    (PutOperator::FullMerge 0x61f4d60 assigns the last operand of the
    deque to *new_value; used here as the concrete wrapped operator
    for end-to-end checks.)
    """

    def full_merge_v2(self, key, existing_value, operands):
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if existing_value is not None:
            if type(existing_value) not in (bytes, bytearray, memoryview):
                raise ValueError("existing_value must be an exact byte buffer")
        if type(operands) not in (list, tuple):
            raise ValueError("operands must be an exact list or tuple")
        if operands:
            return True, operands[-1]
        return True, existing_value if existing_value is not None else b""

    def partial_merge_multi(self, key, operands):
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if type(operands) not in (list, tuple):
            raise ValueError("operands must be an exact list or tuple")
        if operands:
            return True, operands[-1]
        return True, b""


class RecordingMergeOperator(WrappedMergeOperator):
    """Wrapped operator that records what it was called with."""

    def __init__(self, reply=True, reply_value=b"merged"):
        _exact_bool(reply, "reply")
        if type(reply_value) not in (bytes, bytearray, memoryview):
            raise ValueError("reply_value must be an exact byte buffer")
        self.calls = []
        self.reply = reply
        self.reply_value = reply_value

    def full_merge_v2(self, key, existing_value, operands):
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if existing_value is not None:
            if type(existing_value) not in (bytes, bytearray, memoryview):
                raise ValueError("existing_value must be an exact byte buffer")
        if type(operands) not in (list, tuple):
            raise ValueError("operands must be an exact list or tuple")
        self.calls.append(("full_merge_v2", key, existing_value,
                           list(operands)))
        return self.reply, self.reply_value

    def partial_merge_multi(self, key, operands):
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if type(operands) not in (list, tuple):
            raise ValueError("operands must be an exact list or tuple")
        self.calls.append(("partial_merge_multi", key, list(operands)))
        return self.reply, self.reply_value


class TtlMergeOperator:
    """TtlMergeOperator (vtable 0x64d9558, object size 0x38).

    Fields: +0x20 shared_ptr<MergeOperator> (wrapped), +0x30 SystemClock*.
    """

    NAME = "TtlMergeOperator"
    LEGACY_NAME = "Merge By TTL"

    def __init__(self, wrapped, clock):
        if wrapped is not None:
            _exact_obj(wrapped, "wrapped")
        if clock is not None:
            _exact_obj(clock, "clock")
        self.wrapped = wrapped
        self.clock = clock

    def name(self):
        return self.NAME

    def short_name(self):
        # Slot 18: the empty-string stub 0x5d2ca10.
        return ""

    def is_instance_of(self, name):
        _exact_str(name, "name")
        # 0x6202520: "Merge By TTL", Name(), or the slot-18 short name.
        if name == self.LEGACY_NAME:
            return True
        if name == self.name():
            return True
        return name != "" and name == self.short_name()

    def wrapped_operator(self):
        # Slot 17: 0x6200940 returns the wrapped pointer.
        return self.wrapped

    def prepare_options(self, config_options):
        """Slot 5: resolve a null clock via 0x5fcf430, then base PrepareOptions."""
        _exact_obj(config_options, "config_options")
        if self.clock is None:
            self.clock = config_options.resolve_clock()
        return True

    def validate_options(self):
        """Slot 6: error on a null wrapped operator or clock, else base ValidateOptions."""
        if self.wrapped is None:
            return (False,
                    "UserMergeOperator required by TtlMergeOperator")
        if self.clock is None:
            return (False, "SystemClock required by TtlMergeOperator")
        return (True, None)

    def full_merge_v2(self, key, existing_value, operands, logger):
        """0x6206610.  existing_value is None when the key is absent."""
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if existing_value is not None:
            if type(existing_value) not in (bytes, bytearray, memoryview):
                raise ValueError("existing_value must be an exact byte buffer")
        if type(operands) not in (list, tuple):
            raise ValueError("operands must be an exact list or tuple")
        if logger is not None:
            _exact_obj(logger, "logger")
        if existing_value is not None and len(existing_value) <= 3:
            logger.log_error(_err(
                36, "Could not remove timestamp from existing value."))
            return MergeResult(False, None)
        stripped = []
        for operand in operands:
            if len(operand) <= 3:
                logger.log_error(_err(
                    45, "Could not remove timestamp from operand value."))
                return MergeResult(False, None)
            stripped.append(strip_timestamp(operand))
        existing = (strip_timestamp(existing_value)
                    if existing_value is not None else None)
        ok, merged = self.wrapped.full_merge_v2(key, existing, stripped)
        if not ok:
            return MergeResult(False, None)
        try:
            now = self.clock.get_current_time()
        except ClockFailure:
            logger.log_error(_err(
                86, "Could not get current time to be attached internally "
                    "to the new value."))
            return MergeResult(False, None)
        return MergeResult(True, append_timestamp(merged, now))

    def partial_merge_multi(self, key, operands, logger):
        """0x6201c90.  Operands are walked in 0x200-byte (32-Slice) chunks."""
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if type(operands) not in (list, tuple):
            raise ValueError("operands must be an exact list or tuple")
        if logger is not None:
            _exact_obj(logger, "logger")
        stripped = []
        for i in range(0, len(operands), 32):
            for operand in operands[i:i + 32]:
                if len(operand) <= 3:
                    logger.log_error(_err(
                        108, "Could not remove timestamp from value."))
                    return MergeResult(False, None)
                stripped.append(strip_timestamp(operand))
        ok, merged = self.wrapped.partial_merge_multi(key, stripped)
        if not ok:
            return MergeResult(False, None)
        try:
            now = self.clock.get_current_time()
        except ClockFailure:
            logger.log_error(_err(
                126, "Could not get current time to be attached internally "
                     "to the new value."))
            return MergeResult(False, None)
        return MergeResult(True, append_timestamp(merged, now))


class WrappedCompactionFilter:
    """Interface for the wrapped CompactionFilter (vtable slot 19)."""

    def filter(self, level, key, existing_value):
        """Return KEEP (0) or REMOVE (1)."""
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if type(existing_value) not in (bytes, bytearray, memoryview):
            raise ValueError("existing_value must be an exact byte buffer")
        raise NotImplementedError

    def filter_merge_operand(self, level, key, existing_value):
        """Slot 20; the base default returns False."""
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if type(existing_value) not in (bytes, bytearray, memoryview):
            raise ValueError("existing_value must be an exact byte buffer")
        return False


class RecordingCompactionFilter(WrappedCompactionFilter):
    """Wrapped filter that records what it was called with."""

    def __init__(self, decision=KEEP, merge_operand=False):
        _exact_int(decision, "decision", 1 << 512, -(1 << 512))
        _exact_bool(merge_operand, "merge_operand")
        self.calls = []
        self.decision = decision
        self.merge_operand = merge_operand

    def filter(self, level, key, existing_value):
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if type(existing_value) not in (bytes, bytearray, memoryview):
            raise ValueError("existing_value must be an exact byte buffer")
        self.calls.append(("filter", level, key, existing_value))
        return self.decision

    def filter_merge_operand(self, level, key, existing_value):
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if type(existing_value) not in (bytes, bytearray, memoryview):
            raise ValueError("existing_value must be an exact byte buffer")
        self.calls.append(("filter_merge_operand", level, key,
                           existing_value))
        return self.merge_operand


class TtlCompactionFilter:
    """TtlCompactionFilter (vtable 0x64d9630, object size 0x40).

    Fields: +0x20 wrapped CompactionFilter*, +0x30 ttl (int),
    +0x38 SystemClock*.
    """

    NAME = "TtlCompactionFilter"
    LEGACY_NAME = "Delete By TTL"

    def __init__(self, wrapped, ttl, clock):
        if wrapped is not None:
            _exact_obj(wrapped, "wrapped")
        _exact_int(ttl, "ttl", 1 << 512, -(1 << 512))
        if clock is not None:
            _exact_obj(clock, "clock")
        self.wrapped = wrapped
        self.ttl = ttl
        self.clock = clock

    def name(self):
        return self.NAME

    def short_name(self):
        # Slot 18: the empty-string stub 0x5d2ca10.
        return ""

    def is_instance_of(self, name):
        _exact_str(name, "name")
        # 0x6202440: "Delete By TTL", Name(), or the slot-18 short name.
        if name == self.LEGACY_NAME:
            return True
        if name == self.name():
            return True
        return name != "" and name == self.short_name()

    def wrapped_filter(self):
        # Slot 17: 0x62008e0 returns the wrapped pointer.
        return self.wrapped

    def prepare_options(self, config_options):
        """Slot 5: resolve a null clock via 0x5fcf430, then base PrepareOptions."""
        _exact_obj(config_options, "config_options")
        if self.clock is None:
            self.clock = config_options.resolve_clock()
        return True

    def validate_options(self):
        """Slot 6: error on a null clock, else base ValidateOptions."""
        if self.clock is None:
            return (False, "SystemClock required by TtlCompactionFilter")
        return (True, None)

    def filter(self, level, key, existing_value):
        """0x6203520.  Returns (decision, new_value, value_changed).

        new_value is the value to write back when value_changed is
        True; it carries the original timestamp re-appended.
        """
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if type(existing_value) not in (bytes, bytearray, memoryview):
            raise ValueError("existing_value must be an exact byte buffer")
        if is_expired(existing_value, self.ttl, self.clock):
            return (REMOVE, None, False)
        if self.wrapped is None:
            return (KEEP, None, False)
        decision = self.wrapped.filter(
            level, key, strip_timestamp(existing_value))
        if decision != KEEP:
            return (REMOVE, None, False)
        # Wrapped filter kept the value but may have changed it:
        # the caller reports that through value_changed; here the
        # model takes the changed value as an argument instead.
        return (KEEP, None, False)

    def filter_with_change(self, level, key, existing_value,
                           changed_value):
        """Filter where the wrapped filter changed the value.

        changed_value is the wrapped filter's *new_value output
        (payload without a timestamp); the TTL filter re-appends the
        original value's timestamp and reports value_changed.
        """
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        if type(existing_value) not in (bytes, bytearray, memoryview):
            raise ValueError("existing_value must be an exact byte buffer")
        if changed_value is not None:
            if type(changed_value) not in (bytes, bytearray, memoryview):
                raise ValueError("changed_value must be an exact byte buffer")
        if is_expired(existing_value, self.ttl, self.clock):
            return (REMOVE, None, False)
        if self.wrapped is None:
            return (KEEP, None, False)
        decision = self.wrapped.filter(
            level, key, strip_timestamp(existing_value))
        if decision != KEEP:
            return (REMOVE, None, False)
        if changed_value is None:
            return (KEEP, None, False)
        return (KEEP,
                changed_value + existing_value[-TS_LEN:], True)

    def filter_v2(self, level, key, value_type, existing_value,
                  changed_value=None):
        """0x5d2e4a0.  Returns (decision, new_value, value_changed)."""
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        _exact_int(value_type, "value_type", 1 << 512, -(1 << 512))
        if type(existing_value) not in (bytes, bytearray, memoryview):
            raise ValueError("existing_value must be an exact byte buffer")
        if changed_value is not None:
            if type(changed_value) not in (bytes, bytearray, memoryview):
                raise ValueError("changed_value must be an exact byte buffer")
        if value_type == K_VALUE:
            # FilterV2 delegates to Filter (slot 0x98) for kValue:
            # expiry first, then the wrapped-null check.
            if is_expired(existing_value, self.ttl, self.clock):
                return (REMOVE, None, False)
            if self.wrapped is None:
                return (KEEP, None, False)
            decision = self.wrapped.filter(
                level, key, strip_timestamp(existing_value))
            if decision != KEEP:
                return (REMOVE, None, False)
            if changed_value is None:
                return (KEEP, None, False)
            return (CHANGE_VALUE,
                    changed_value + existing_value[-TS_LEN:], True)
        if value_type == K_MERGE_OPERAND:
            # Slot 20 (FilterMergeOperand) is the base default here,
            # which returns False -> kKeep.
            if self.wrapped is not None and self.wrapped.filter_merge_operand(
                    level, key, existing_value):
                return (REMOVE, None, False)
            return (KEEP, None, False)
        return (KEEP, None, False)

    def filter_v3(self, level, key, value_type, existing_value,
                  changed_value=None):
        """0x5d2f8a0.  kWideColumnEntity is kept; otherwise FilterV2."""
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        if type(key) not in (bytes, bytearray, memoryview):
            raise ValueError("key must be an exact byte buffer")
        _exact_int(value_type, "value_type", 1 << 512, -(1 << 512))
        if type(existing_value) not in (bytes, bytearray, memoryview):
            raise ValueError("existing_value must be an exact byte buffer")
        if changed_value is not None:
            if type(changed_value) not in (bytes, bytearray, memoryview):
                raise ValueError("changed_value must be an exact byte buffer")
        if value_type == K_WIDE_COLUMN_ENTITY:
            return (KEEP, None, False)
        # Slot 21 (FilterV2) is the canonical base here, so FilterV3
        # falls through to the FilterV2 mapping.
        return self.filter_v2(level, key, value_type, existing_value,
                              changed_value)

    def ignore_snapshots(self):
        # Slot 24: the ret-1 stub 0x5df72f0.
        return True

    def filter_merge_operand(self):
        # Slot 20: the ret-0 stub 0x5d2ca30 (base default: false).
        return False

    def prepare_blob_output(self):
        # Slot 23: the ret-0 stub 0x5d2ca40 (BlobDecision::kKeep).
        return KEEP

    def is_stacked_blob_db_internal_compaction_filter(self):
        # Slot 25: the ret-0 stub 0x5d2ca50.
        return False


class WrappedCompactionFilterFactory:
    """Interface for the wrapped CompactionFilterFactory (slot 20)."""

    def create_compaction_filter(self, context):
        if context is not None:
            _exact_dict(context, "context")
        raise NotImplementedError


class RecordingCompactionFilterFactory(WrappedCompactionFilterFactory):
    def __init__(self, wrapped_filter=None):
        if wrapped_filter is not None:
            _exact_obj(wrapped_filter, "wrapped_filter")
        self.wrapped_filter = wrapped_filter
        self.calls = []

    def create_compaction_filter(self, context):
        if context is not None:
            _exact_dict(context, "context")
        self.calls.append(context)
        return self.wrapped_filter


class TtlCompactionFilterFactory:
    """TtlCompactionFilterFactory (vtable 0x64d9718, object size 0x40).

    Fields: +0x20 ttl (int), +0x28 SystemClock*,
    +0x30 shared_ptr<CompactionFilterFactory> (wrapped).
    """

    NAME = "TtlCompactionFilterFactory"

    def __init__(self, ttl, clock, wrapped_factory):
        _exact_int(ttl, "ttl", 1 << 512, -(1 << 512))
        if clock is not None:
            _exact_obj(clock, "clock")
        if wrapped_factory is not None:
            _exact_obj(wrapped_factory, "wrapped_factory")
        self.ttl = ttl
        self.clock = clock
        self._wrapped = wrapped_factory

    def name(self):
        return self.NAME

    def short_name(self):
        # Slot 18: the empty-string stub 0x5d2ca10.
        return ""

    def is_instance_of(self, name):
        _exact_str(name, "name")
        # Slot 16 is the shared default 0x5d2e770: Name() or the
        # slot-18 short name (empty name never matches).
        if name == "":
            return False
        if name == self.name():
            return True
        return name == self.short_name()

    def wrapped_factory(self):
        # Slot 17: 0x6200920 returns the wrapped pointer.
        return self._wrapped

    def prepare_options(self, config_options):
        """Slot 5: resolve a null clock via 0x5fcf430, then base PrepareOptions."""
        _exact_obj(config_options, "config_options")
        if self.clock is None:
            self.clock = config_options.resolve_clock()
        return True

    def validate_options(self):
        """Slot 6: error on a null clock, else base ValidateOptions."""
        if self.clock is None:
            return (False,
                    "SystemClock required by TtlCompactionFilterFactory")
        return (True, None)

    def create_compaction_filter(self, context):
        """0x6202ba0.  Returns a TtlCompactionFilter wrapping the
        factory's own filter, or None when the context has no filter
        factory (context+0x30 null)."""
        if context is not None:
            _exact_dict(context, "context")
        if context is None or context.get("filter_factory") is None:
            return None
        wrapped = self._wrapped.create_compaction_filter(context)
        return TtlCompactionFilter(wrapped, self.ttl, self.clock)
