"""Python model of the node #115 tag-13 inner query pinned by
RE-001-tag13-query-2cf0-115.

Routines (node #115, work/hl-node-115.bin):
  * tag-13 inner query      0x61b2cf0..0x61b3596
  * count-mismatch helper   0x61cf670..0x61cf767
  * mismatch cleanup        0x61cf650..0x61cf666
  * shared cleanup fragment 0x61b2ca8..0x61b2ce2
  * throttle gate           0x61b1930..0x61b19e7
  * limit check             0x61b1910..0x61b192b
  * flag-bit setter         0x61b18b0..0x61b18c8
  * frame-and-deliver       0x61b1a10..0x61b1ac6
  * ULEB128 encoder         0x61bd410..0x61bd4e9
  * frame builder           0x61b1260..0x61b13a3

The tag-13 query is the fifth caller of the throttle gate pinned
in the open PR #3001 and #3004 packets: same gate, same
handler-chain walk shape, same framing and delivery, but the
largest of the family (2694 bytes) and the only one with a
count-mismatch prologue and a record loop. It takes two parallel
ranges -- a range of 16-byte {data pointer, length} records and
a range of 8-byte elements -- whose counts must agree; on a
mismatch it returns an error record (code 2) holding the message
"the CFs size and keys size does not match!" instead of building.
On the build path it walks nine handler links (tenth link's slot
when all nine match), then builds mask8 (bits 8, 9, 10) ||
LE32(count) || ULEB128(len(S2)) || S2 || ULEB128(len(S3)) || S3,
where S2 concatenates one LE32 per element (each from virtual
slot +0x18 on the element) and S3 concatenates one
ULEB128(len) || data per record. Virtual targets (slot +0x20,
slot +0x10, the handler slot +0x98, each element's slot +0x18)
are injected as callables so the behavior is testable without
the target's vtables.
"""

import struct

WALKER = 0x5D4D490
TAG_MASK = {3: 0x02, 4: 0x01, 5: 0x04, 6: 0x08, 13: 0x10}
MAX_STRING = 0x3FFFFFFFFFFFFFFF
LENGTH_ERROR = "basic_string::append"
MISMATCH_MESSAGE = b"the CFs size and keys size does not match!"
MISMATCH_CODE = 2


MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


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
    _exact_str(LENGTH_ERROR, "length error")
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(MAX_STRING, "max string", 1 << 512, -(1 << 512))
    _exact_int(MISMATCH_CODE, "mismatch code", 1 << 512, -(1 << 512))
    _exact_bytes(MISMATCH_MESSAGE, "mismatch message")
    _exact_dict(TAG_MASK, "tag mask")
    _exact_pinned(TAG_MASK, "tag mask")
    _exact_int(WALKER, "walker", 1 << 512, -(1 << 512))

def _exact(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _qword(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    return _exact(value, name) & MASK64


def _dword(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    return _exact(value, name) & MASK32


def _byte(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    return _exact(value, name) & 0xFF


class LengthError(Exception):
    """Raised where the binary throws __throw_length_error."""


def uleb128(value):
    """The 0x61bd410 encoder: 1 byte to 0x7f, 2 to 0x3fff,
    3 to 0x1fffff, 4 to 0xfffffff, 5 above."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _dword(value, "uleb128 value")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def set_bit(mask, bit):
    """The 0x61b18b0 flag-bit setter: returns (new mask, changed),
    where changed is 1 exactly when the bit was clear before."""
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    _exact_int(bit, "bit", 1 << 512, -(1 << 512))
    new = mask | (1 << bit)
    return new, 1 if new != mask else 0


def check_append_room(size, needed):
    """The length guard every append in the query and the frame
    builder applies: remaining capacity must exceed the needed
    length, else __throw_length_error("basic_string::append")."""
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    _exact_int(needed, "needed", 1 << 512, -(1 << 512))
    if MAX_STRING - size <= needed:
        raise LengthError(LENGTH_ERROR)


def join_mismatch_message(first, second):
    """The 0x61cf670 count-mismatch helper: returns first, or
    first + ": " + second when the second string is non-empty.
    The tag-13 query passes an empty second string, so the
    result is the first string alone."""
    _exact_bytes(first, "first")
    _exact_bytes(second, "second")
    if second:
        return first + b": " + second
    return first


class Obj:
    """The obj the query takes in rsi: chain head at +0x00, limit
    at +0x08, throttle limit at +0x10, flag bits at +0x18,
    delivery target at +0x28, throttle counter at +0x30. The
    target's slot +0x20 is injected as `slot20`."""

    def __init__(self, chain_head, limit8, limit10, flags18,
                 target, slot20):
        if type(chain_head) not in (list, tuple):
            raise ValueError("chain_head must be an exact list or tuple")
        if isinstance(limit8, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool)) and type(limit8) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("limit8 must be exact")
        if isinstance(limit10, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool)) and type(limit10) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("limit10 must be exact")
        if isinstance(flags18, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool)) and type(flags18) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("flags18 must be exact")
        if type(target) is bool or type(target) is float or (isinstance(target, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(target) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("target must be exact")
        _exact_callable(slot20, "slot20")
        self.chain_head = chain_head
        self.limit8 = limit8
        self.limit10 = limit10
        self.flags18 = flags18
        self.target = target
        self.counter30 = 0
        self.slot20 = slot20


def limit_check(obj):
    """The 0x61b1910 limit check: 1 exactly when the limit at
    obj+0x08 is below the target slot +0x20 return (unsigned)."""
    if type(obj) is bool or type(obj) is float or (isinstance(obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("obj must be exact")
    return 1 if _qword(obj.limit8, "limit at obj+0x08") \
        < _qword(obj.slot20(), "slot +0x20 return") else 0


def gate(obj, tag):
    """The 0x61b1930 throttle gate. Returns True exactly when the
    message must be built, False when the query must be skipped
    (and the out record zeroed). The gate mutates the throttle
    counter at obj+0x30 on the counter path. Tag 13 selects flag
    mask 0x10 through the jump table at 0x97c5f4."""
    if type(obj) is bool or type(obj) is float or (isinstance(obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("obj must be exact")
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    if limit_check(obj):
        return False
    mask = TAG_MASK.get(tag)
    if mask is not None and _qword(obj.flags18, "flag bits") & mask:
        return False
    counter = (_qword(obj.counter30, "throttle counter") + 1) & MASK64
    limit10 = _qword(obj.limit10, "throttle limit")
    obj.counter30 = counter
    if counter < limit10:
        return False
    obj.counter30 = 0
    return True


def pick_handler(links):
    """The chain walk of the tag-13 query: links are the vtable
    slot +0x98 values of the ten links reachable via +0x20 from
    *(obj). Returns the index of the first link whose slot
    differs from the walker, or 9 when all nine comparisons pass
    (the tenth link's slot is then called unconditionally). Three
    links shallower than the tag-3/tag-4 queries, whose walk
    compares twelve links and calls the thirteenth."""
    if type(links) not in (list, tuple):
        raise ValueError("links must be an exact list or tuple")
    if len(links) < 10:
        raise ValueError("the walk needs ten reachable links")
    for i in range(9):
        if _qword(links[i], "handler slot") != WALKER:
            return i
    return 9


def build_s2(elements):
    """The tag-13 query's first per-element string: one LE32 per
    element, each the u32 returned by virtual slot +0x18 on the
    element. `elements` is a list of zero-argument callables."""
    if type(elements) not in (list, tuple):
        raise ValueError("elements must be an exact list or tuple")
    out = bytearray()
    for slot18 in elements:
        value = _dword(slot18(), "slot +0x18 return")
        check_append_room(len(out), 4)
        out += struct.pack("<I", value)
    return bytes(out)


def build_s3(records):
    """The tag-13 query's second per-record string: one
    ULEB128(len) || data per 16-byte {data, length} record. The
    length is encoded from its low 32 bits while the full length
    is appended; each pair is appended unconditionally, even for
    a zero length."""
    if type(records) not in (list, tuple):
        raise ValueError("records must be an exact list or tuple")
    for _r in records:
        if type(_r) not in (list, tuple) or len(_r) != 2:
            raise ValueError("records entries must be exact pairs")
        _exact_bytes(_r[0], "records data")
        _exact_int(_r[1], "records length", 1 << 512, -(1 << 512))
    out = bytearray()
    for data, length in records:
        length = _exact(length, "record length")
        if length < 0:
            raise ValueError("record length must not be negative")
        if length > len(data):
            raise ValueError("record length exceeds supplied data")
        encoded = uleb128(length & 0xFFFFFFFF)
        check_append_room(len(out), len(encoded))
        out += encoded
        check_append_room(len(out), length)
        out += data[:length]
    return bytes(out)


def build_message_tag13(records, elements):
    """The tag-13 query's message: mask8 || LE32(count) ||
    ULEB128(len(S2)) || S2 || ULEB128(len(S3)) || S3. The mask
    has bits 8, 9 and 10 (0x700); count is the number of records
    (equal to the number of elements on this path); the two
    lengths are encoded from their low 32 bits."""
    if type(records) not in (list, tuple):
        raise ValueError("records must be an exact list or tuple")
    for _r in records:
        if type(_r) not in (list, tuple) or len(_r) != 2:
            raise ValueError("records entries must be exact pairs")
        _exact_bytes(_r[0], "records data")
        _exact_int(_r[1], "records length", 1 << 512, -(1 << 512))
    if type(elements) not in (list, tuple):
        raise ValueError("elements must be an exact list or tuple")
    if len(records) != len(elements):
        raise ValueError("record and element counts differ")
    mask = 0
    for bit in (8, 9, 10):
        mask, _ = set_bit(mask, bit)
    s2 = build_s2(elements)
    s3 = build_s3(records)
    out = bytearray()
    check_append_room(len(out), 8)
    out += struct.pack("<Q", mask)
    check_append_room(len(out), 4)
    out += struct.pack("<I", len(records) & 0xFFFFFFFF)
    encoded_s2 = uleb128(len(s2) & 0xFFFFFFFF)
    check_append_room(len(out), len(encoded_s2))
    out += encoded_s2
    check_append_room(len(out), len(s2))
    out += s2
    encoded_s3 = uleb128(len(s3) & 0xFFFFFFFF)
    check_append_room(len(out), len(encoded_s3))
    out += encoded_s3
    check_append_room(len(out), len(s3))
    out += s3
    return bytes(out)


def frame(handler_return, tag, message):
    """The 0x61b1260 frame builder: raw8(return) || byte(tag) ||
    LE32(len(message)) || message."""
    _exact_int(handler_return, "handler_return", 1 << 512, -(1 << 512))
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    _exact_bytes(message, "message")
    out = bytearray()
    check_append_room(len(out), 8)
    out += struct.pack("<Q", _qword(handler_return, "handler return"))
    check_append_room(len(out), 1)
    out.append(_byte(tag, "frame tag"))
    check_append_room(len(out), 4)
    out += struct.pack("<I", len(message) & MASK32)
    check_append_room(len(out), len(message))
    out += message
    return bytes(out)


def zero_out_record():
    """The out record the query writes on the gate-true path:
    u32 0 at +0x00, u16 0 at +0x04, qword 0 at +0x08."""
    return {"u32": 0, "u16": 0, "qword": 0}


def error_out_record():
    """The out record the query writes on the count-mismatch
    path: u32 2 at +0x00, u16 0 at +0x04, and at +0x08 a pointer
    to a heap buffer holding MISMATCH_MESSAGE (modelled here as
    the message bytes themselves). Bytes 6..7 of the record are
    never written on this path."""
    return {"u32": MISMATCH_CODE, "u16": 0, "qword": MISMATCH_MESSAGE}


def tag13_query(obj, records, elements, handler=None, deliver=None):
    """The tag-13 inner query end to end. `records` is a list of
    (data bytes, length) pairs (the 16-byte-record range);
    `elements` is a list of zero-argument callables standing in
    for the virtual slot +0x18 call on each element of the
    qword range; `handler(link_index)` stands in for the
    chain-walk slot call and returns the handler's qword;
    `deliver(out, target, frame_bytes)` stands in for the
    target's virtual slot +0x10 and fills the out record.
    Returns (out record dict, frame bytes or None)."""
    if type(obj) is bool or type(obj) is float or (isinstance(obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("obj must be exact")
    if type(records) not in (list, tuple):
        raise ValueError("records must be an exact list or tuple")
    for _r in records:
        if type(_r) not in (list, tuple) or len(_r) != 2:
            raise ValueError("records entries must be exact pairs")
        _exact_bytes(_r[0], "records data")
        _exact_int(_r[1], "records length", 1 << 512, -(1 << 512))
    if type(elements) not in (list, tuple):
        raise ValueError("elements must be an exact list or tuple")
    if handler is not None:
        _exact_callable(handler, "handler")
    if deliver is not None:
        _exact_callable(deliver, "deliver")
    _exact_tables()
    if len(records) != len(elements):
        message = join_mismatch_message(MISMATCH_MESSAGE, b"")
        out = error_out_record()
        assert out["qword"] == message
        return out, None
    out = zero_out_record()
    if not gate(obj, 13):
        return out, None
    index = pick_handler(obj.chain_head)
    value = handler(index)
    message = build_message_tag13(records, elements)
    framed = frame(value, 13, message)
    deliver(out, obj.target, framed)
    return out, framed
