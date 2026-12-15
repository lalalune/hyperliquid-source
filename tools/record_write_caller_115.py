"""Python model of the node #115 record-write caller.

Pinned from the node #115 binary (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
the record-write caller 0x5fc6070..0x5fc6e8b, its sibling record
write 0x5f0f3d0..0x5f0f8c1, the validator 0x5fb9a10..0x5fb9bcb, the
hashmap find-or-insert 0x5fc5e30..0x5fc5fdf with its rehash
0x5fc5cf0..0x5fc5e2d, the map lower_bound 0x5fb7040..0x5fb70d2,
the hash combine 0x5fb70e0..0x5fb7131, the Status move-assign
0x5fb71b0..0x5fb7219, the produce-request init
0x60b21f0..0x60b2262, the strdup helper 0x61cf610..0x61cf64f,
the no-op stub 0x5d54f00..0x5d54f05, the closed-path delegate
0x5fbed30..0x5fbf077 with its counter getter/setter, vector
grow and finalizer, the min-register 0x5f0a1a0..0x5f0a1d0, and
the post-write hook 0x5fb6a60..0x5fb6bbf. The record-write
entry 0x5f0f930, the record insert 0x5f0e890, the varint32
encoder 0x61bd410 and the Status builder 0x61cf670 are pinned
by the #3337/#3330 packets and are injected here as callables;
the 64-bit hash 0x61c3530, the duplicate-detector check
0x5fbe340 and the virtual produce slots are contract-only and
are likewise injected.

Every branch condition below was read off the disassembly with
the AT&T operand order in mind (`cmp src,dst` subtracts src
from dst, so `cmp mem,reg; jb` jumps when reg < mem). The
three magnitude gates that decide the fallback, the sibling
update and the fallback finalizer are therefore: a length
above 0xffffffff is "too large"; an in-place update happens
only when the new value fits (new length <= stored length);
the fallback rolls back only when the built key exceeds the
+0x28 maximum length (a zero maximum disables the check).
"""

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SNAPSHOT_VTABLE = 0x64C92D0
SNAPSHOT_TYPEINFO = 0x96CE30
SNAPSHOT_TYPEINFO_PTR = 0x64C9158
SNAPSHOT_VTABLE_SLOTS = (0x5D484B0, 0x5D484C0, 0x5D484D0, 0x5D54F10, 0x5D54F30)

HASH_SEED = 0xD28AAD72F49BD50B
SIBLING_FOLD_SEED = 0x77A00858DDD37F21
FALLBACK_HASH_SEEDS = (0x0, 0xD28AAD72F49BD50B, 0xA5155AE5E937AA16, 0x4A2AB5CBD26F542C)

CANONICAL_PRODUCT1 = 0x5F04D80
CANONICAL_PRODUCT2 = 0x5D2CA80

VALIDATOR_BAD_CF = "Invalid column family specified in write batch"
FALLBACK_KEY_TOO_LARGE = "key is too large"
FALLBACK_VALUE_TOO_LARGE = "value is too large"
STRING_APPEND_OVERFLOW = "basic_string::append"

U32_MAX = 0xFFFFFFFF
ABORTED_MEMORY_LIMIT = 0x70A  # code byte 0x0a (kAborted), subcode byte 0x07


class Status:
    """A 16-byte Status {+0 u32 code, +4 u16 code2, +8 msg ptr}."""

    def __init__(self, code=0, code2=0, msg=None):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        _exact_int(code2, "code2", 1 << 512, -(1 << 512))
        if msg is not None:
            if type(msg) not in (str, bytes):
                raise ValueError("msg must be exact text or bytes")
        self.code = code
        self.code2 = code2
        self.msg = msg

    def __eq__(self, other):
        if type(other) is bool or type(other) is float or (isinstance(other, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(other) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("other must be exact")
        return (isinstance(other, Status) and self.code == other.code
                and self.code2 == other.code2 and self.msg == other.msg)

    def __repr__(self):
        return "Status(%#x, %#x, %r)" % (self.code, self.code2, self.msg)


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
    _exact_int(ABORTED_MEMORY_LIMIT, "aborted memory limit", 1 << 512, -(1 << 512))
    _exact_int(CANONICAL_PRODUCT1, "canonical product1", 1 << 512, -(1 << 512))
    _exact_int(CANONICAL_PRODUCT2, "canonical product2", 1 << 512, -(1 << 512))
    _exact_str(DIGEST, "digest")
    _exact_tuple(FALLBACK_HASH_SEEDS, "fallback hash seeds")
    _exact_pinned(FALLBACK_HASH_SEEDS, "fallback hash seeds")
    _exact_str(FALLBACK_KEY_TOO_LARGE, "fallback key too large")
    _exact_str(FALLBACK_VALUE_TOO_LARGE, "fallback value too large")
    _exact_int(HASH_SEED, "hash seed", 1 << 512, -(1 << 512))
    _exact_dict(PRODUCE_REQUEST, "produce request")
    _exact_pinned(PRODUCE_REQUEST, "produce request")
    _exact_int(SIBLING_FOLD_SEED, "sibling fold seed", 1 << 512, -(1 << 512))
    _exact_int(SNAPSHOT_TYPEINFO, "snapshot typeinfo", 1 << 512, -(1 << 512))
    _exact_int(SNAPSHOT_TYPEINFO_PTR, "snapshot typeinfo ptr", 1 << 512, -(1 << 512))
    _exact_int(SNAPSHOT_VTABLE, "snapshot vtable", 1 << 512, -(1 << 512))
    _exact_tuple(SNAPSHOT_VTABLE_SLOTS, "snapshot vtable slots")
    _exact_pinned(SNAPSHOT_VTABLE_SLOTS, "snapshot vtable slots")
    _exact_str(STRING_APPEND_OVERFLOW, "string append overflow")
    _exact_int(U32_MAX, "u32 max", 1 << 512, -(1 << 512))
    _exact_str(VALIDATOR_BAD_CF, "validator bad cf")

def empty_status():
    return Status(0, 0, None)


def status_move(dst, src):
    """Status move-assign 0x5fb71b0: copy the 6 header bytes and
    the message pointer, zero the source, delete[] the
    destination's old message (modelled as dropping it)."""
    _exact_obj(dst, "dst")
    _exact_obj(src, "src")
    dst.code, dst.code2, dst.msg = src.code, src.code2, src.msg
    src.code, src.code2, src.msg = 0, 0, None
    return dst


def status_build(code, msg):
    """Status builder 0x61cf670: Status{code, code2=0, msg}."""
    _exact_int(code, "code", 1 << 512, -(1 << 512))
    if msg is not None:
        if type(msg) not in (str, bytes):
            raise ValueError("msg must be exact text or bytes")
    return Status(code, 0, msg)


def varint_encode(value):
    """Varint32 encoder 0x61bd410: unsigned LEB128, 7 bits per byte."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    out = bytearray()
    value &= U32_MAX
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def varint_decode(buf, pos=0):
    """Varint decoder 0x61bd4f0: returns (value, next_pos). The
    short form is a single byte; the long form is LEB128."""
    _exact_image_data(buf, "buf")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    if buf[pos] & 0x80:
        value = 0
        shift = 0
        while True:
            byte = buf[pos]
            pos += 1
            value |= (byte & 0x7F) << shift
            if not byte & 0x80:
                break
            shift += 7
        return value, pos
    return buf[pos], pos + 1


# Produce-request init 0x60b21f0 (0x90 bytes), as built by the
# caller on the code-1 path: the +0x2c qword is 0x101 as
# initialised and 0x001 after the caller clears its 0x2d byte.
PRODUCE_REQUEST = {
    0x00: 0, 0x08: 0, 0x10: 0, 0x18: 0, 0x20: 0, 0x28: 0,
    0x2C: 0x001, 0x34: 0, 0x38: 0, 0x48: 0, 0x50: 0, 0x58: 0,
    0x68: 0, 0x78: -1, 0x80: 0, 0x84: 4, 0x88: 0x100,
}


def produce_request_init():
    """Produce-request init 0x60b21f0 plus the caller's +0x2c fix."""
    return dict(PRODUCE_REQUEST)


def strdup_into(slot, value):
    """Strdup helper 0x61cf610: allocate a copy of the string and
    store its pointer in slot[0]; returns the slot."""
    _exact_list(slot, "slot")
    if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("value must be exact")
    slot[0] = bytes(value) if isinstance(value, (bytes, bytearray)) else value
    return slot


def hash_combine(out, a_data, a_len, b_data, b_len, hash64, seed=HASH_SEED):
    """Hash combine 0x5fb70e0: *out ^= H(seed, a) ^ H(seed, b).
    H is the contract-only 64-bit hash 0x61c3530, injected.
    The combine itself always uses HASH_SEED; the sibling
    fold passes SIBLING_FOLD_SEED."""
    _exact_list(out, "out")
    _exact_image_data(a_data, "a_data")
    _exact_int(a_len, "a_len", 1 << 512, -(1 << 512))
    _exact_image_data(b_data, "b_data")
    _exact_int(b_len, "b_len", 1 << 512, -(1 << 512))
    _exact_callable(hash64, "hash64")
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    out[0] ^= hash64(a_data, a_len, seed) ^ hash64(b_data, b_len, seed)


def _next_prime(n):
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    p = n
    while True:
        if p > 1 and all(p % d for d in range(2, int(p ** 0.5) + 1)):
            return p
        p += 1


class HashMap:
    """The unordered_map at owner+0x110 keyed by handle pointer:
    0x18-byte nodes {next +0x00, key +0x08, value +0x10}."""

    def __init__(self):
        self.buckets = [[]]
        self.count = 1
        self.size = 0
        self.load_factor = 1.0

    def __repr__(self):
        return "HashMap(buckets=%d, size=%d)" % (self.count, self.size)


def hashmap_rehash(table):
    """Rehash 0x5fc5cf0: a new bucket array, nodes reinserted by
    key % new_count. The new count follows the libstdc++
    _Prime_rehash_policy growth (next prime at or above twice
    the old count); the exact prime list is not pinned, only
    the growth and the reinsertion."""
    _exact_obj(table, "table")
    new_count = _next_prime(2 * table.count)
    new_buckets = [[] for _ in range(new_count)]
    for chain in table.buckets:
        for node in chain:
            new_buckets[node["key"] % new_count].append(node)
    table.buckets = new_buckets
    table.count = new_count


def hashmap_find_or_insert(table, key):
    """Hashmap find-or-insert 0x5fc5e30: returns the value cell
    (a one-element list) of the node for key, creating a node
    with value 0 when absent; rehashes when the load would
    exceed the 1.0 load factor."""
    _exact_obj(table, "table")
    _exact_int(key, "key", 1 << 512, -(1 << 512))
    idx = key % table.count
    for node in table.buckets[idx]:
        if node["key"] == key:
            return node["value_cell"]
    if table.size + 1 > table.count:
        hashmap_rehash(table)
        idx = key % table.count
    node = {"key": key, "value_cell": [0]}
    table.buckets[idx].append(node)
    table.size += 1
    return node["value_cell"]


class RbMap:
    """The std::map at owner+0x70: 0x40-byte nodes, key at +0x20,
    value at +0x28."""

    def __init__(self):
        self.entries = {}

    def __repr__(self):
        return "RbMap(%d entries)" % len(self.entries)


def map_lower_bound(tree, key):
    """Map lower_bound 0x5fb7040: returns (node or None, hint key
    or None) where the hint is the first key >= the searched
    key (the node the insert would attach to)."""
    _exact_obj(tree, "tree")
    _exact_int(key, "key", 1 << 512, -(1 << 512))
    for k in sorted(tree.entries):
        if k >= key:
            return (tree.entries[k] if k == key else None, k)
    return (None, None)


def map_insert(tree, key):
    """The inline map insert: returns the existing node when the
    key is present, else allocates a 0x40-byte node with the key
    at +0x20 and inserts it."""
    _exact_obj(tree, "tree")
    _exact_int(key, "key", 1 << 512, -(1 << 512))
    if key in tree.entries:
        return tree.entries[key]
    node = {"key": key, "value": 0}
    tree.entries[key] = node
    return node


def register_min(handle, value):
    """Min-register 0x5f0a1a0: *(handle+0xc38) = min(current,
    value), with 0 treated as unset, via a lock-CAS loop."""
    _exact_dict(handle, "handle")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    current = handle.get("reg_c38", 0)
    if current == 0 or value < current:
        handle["reg_c38"] = value


def validate(owner, out, slots):
    """Validator 0x5fb9a10: (owner, arg3, &Status) -> bool.
    slots: slot10() -> bool, slot18() -> int, slot20() ->
    handle, register(handle, value) -> None."""
    _exact_dict(owner, "owner")
    _exact_obj(out, "out")
    _exact_dict(slots, "slots")
    if not slots["slot10"]():
        if owner.get("f28"):
            out.code, out.code2, out.msg = 0, 0, None
        else:
            out.code, out.code2, out.msg = 4, 0, VALIDATOR_BAD_CF
        return False
    if owner.get("f30"):
        if owner["f30"] < slots["slot18"]():
            out.code, out.code2, out.msg = 0, 0, None
            return False
    if owner.get("f60") is not None:
        owner["f60"][0] = 1
    if owner.get("f38"):
        handle = slots["slot20"]()
        slots["register"](handle, owner["f38"])
    return True


def fallback(out, obj, arg3, arg4, arg5, hash64):
    """Closed-path delegate 0x5fbed30 with its finalizer
    0x5fbebc0. arg4/arg5 are {"data": bytes, "len8": int};
    obj is {"key": bytearray, "key_size": int, "flags": int,
    "klen28": int, "hashes": list, "hash_slack": int} where
    key_size is the key string's size (the counter the
    0x5fbb000 getter reads at *(key+8)) and hashes is the
    vector at obj+0x30. The key string is a pointer to a
    std::string, so the setter bumps its size by 1 before the
    leading-byte append: the byte at the old size index is
    whatever the buffer held (a stale byte)."""
    _exact_obj(out, "out")
    _exact_dict(obj, "obj")
    if type(arg3) is bool or type(arg3) is float or (isinstance(arg3, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg3) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg3 must be exact")
    if type(arg4) is bool or type(arg4) is float or (isinstance(arg4, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg4) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg4 must be exact")
    if type(arg5) is bool or type(arg5) is float or (isinstance(arg5, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg5) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg5 must be exact")
    if hash64 is not None:
        _exact_callable(hash64, "hash64")
    if arg4["len8"] > U32_MAX:
        out.code, out.code2, out.msg = 4, 0, FALLBACK_KEY_TOO_LARGE
        return out
    if arg5["len8"] > U32_MAX:
        out.code, out.code2, out.msg = 4, 0, FALLBACK_VALUE_TOO_LARGE
        return out
    before = obj["key_size"]
    flags_before = obj["flags"]
    obj["key_size"] = before + 1
    key = obj["key"]
    if arg3 != 0:
        _key_set(key, obj["key_size"], 5)
        obj["key_size"] += 1
        key[obj["key_size"]:obj["key_size"]] = varint_encode(arg3)
        obj["key_size"] += len(varint_encode(arg3))
    else:
        _key_set(key, obj["key_size"], 1)
        obj["key_size"] += 1
    key[obj["key_size"]:obj["key_size"]] = varint_encode(arg4["len8"] & U32_MAX)
    obj["key_size"] += len(varint_encode(arg4["len8"] & U32_MAX))
    key[obj["key_size"]:obj["key_size"]] = arg4["data"]
    obj["key_size"] += len(arg4["data"])
    key[obj["key_size"]:obj["key_size"]] = varint_encode(arg5["len8"] & U32_MAX)
    obj["key_size"] += len(varint_encode(arg5["len8"] & U32_MAX))
    key[obj["key_size"]:obj["key_size"]] = arg5["data"]
    obj["key_size"] += len(arg5["data"])
    obj["flags"] |= 2
    # Four-way hash fold over (arg4 bytes, arg5 bytes, the
    # 1-byte 0x01, arg3 as u32) with the pinned seeds.
    folded = hash64(arg4["data"], len(arg4["data"]), FALLBACK_HASH_SEEDS[0])
    folded ^= hash64(arg5["data"], len(arg5["data"]), FALLBACK_HASH_SEEDS[1])
    folded ^= hash64(b"\x01", 1, FALLBACK_HASH_SEEDS[2])
    folded ^= hash64(arg3.to_bytes(4, "little"), 4, FALLBACK_HASH_SEEDS[3])
    obj["hashes"].append(folded)
    # Finalizer 0x5fbebc0: a zero +0x28 maximum disables the
    # check; a built key longer than the maximum rolls the
    # append back and reports Aborted(MemoryLimit).
    if obj["klen28"] != 0 and obj["key_size"] > obj["klen28"]:
        obj["key_size"] = before
        if len(obj["hashes"]) > before:
            obj["hashes"] = obj["hashes"][:before]
        else:
            obj["hash_slack"] = before - len(obj["hashes"])
        obj["flags"] = flags_before
        out.code, out.code2, out.msg = ABORTED_MEMORY_LIMIT, 0, None
        return out
    out.code, out.code2, out.msg = 0, 0, None
    return out


def _key_set(key, pos, byte):
    """Write one byte into the key buffer at pos, extending the
    buffer with zeroes when the position is past its end (the
    buffer retains stale bytes past the string's size)."""
    if type(key) is not bytearray:
        raise ValueError("key must be an exact bytearray")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(byte, "byte", 1 << 512, -(1 << 512))
    while len(key) <= pos:
        key.append(0)
    key[pos] = byte


def sibling_write(out, handle, tag, direct, key, value, arg7, slots):
    """Sibling record write 0x5f0f3d0..0x5f0f8c1. key/value are
    {"data": bytes, "len8": int} slices; the record layout is
    varint(length) + payload (last 8 bytes = trailer) +
    varint(value length) + value bytes. slots: key_build(key,
    tag) -> bytes; product1_slot90() / product1_slot98() ->
    object; product1_slot10(obj, key) -> bool;
    product1_slot18(obj) -> bytes (the found record);
    product2_slot10(obj, key) / product2_slot98(obj, key) ->
    bool; value_length(record, pos) -> int; bucket(handle,
    key) -> int; wrlock(b) / unlock(b); notify(obj, a, b);
    hash64(data, length, seed) -> int; resolve(handle, fold,
    key, value, value_end, typ, hi); validate(out, handle,
    record, trailer_hi, value, value_end); insert(out,
    handle, tag, direct, key, value, arg7, flag, node_value,
    hashmap_slot) -> Status."""
    _exact_obj(out, "out")
    if type(handle) is bool or type(handle) is float or (isinstance(handle, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(handle) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("handle must be exact")
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    if type(direct) is bool or type(direct) is float or (isinstance(direct, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(direct) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("direct must be exact")
    _exact_dict(key, "key")
    _exact_dict(value, "value")
    if type(arg7) is bool or type(arg7) is float or (isinstance(arg7, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg7) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg7 must be exact")
    _exact_dict(slots, "slots")
    key_bytes = slots["key_build"](key, tag)
    prod1 = handle["product1"]
    if prod1["vtable_slot98"] == CANONICAL_PRODUCT1:
        found_obj = slots["product1_slot90"]()
    else:
        found_obj = slots["product1_slot98"]()
    if not slots["product1_slot10"](found_obj, key_bytes):
        return slots["insert"](out, handle, tag, direct, key_bytes,
                               value, arg7, 0, 0, 0)
    record = slots["product1_slot18"](found_obj)
    length, consumed = (varint_decode(record, 0) if record[0] & 0x80
                        else (record[0], 1))
    payload = record[consumed:consumed + length]
    prod2 = handle["product2"]
    if prod2["vtable_slot98"] == CANONICAL_PRODUCT2:
        ok = slots["product2_slot10"](prod2["sub20"], key_bytes)
    else:
        ok = slots["product2_slot98"](prod2, key_bytes)
    if not ok:
        return slots["insert"](out, handle, tag, direct, key_bytes,
                               value, arg7, 0, 0, 0)
    trailer = int.from_bytes(payload[length - 8:length], "little")
    if trailer & 0xFF != direct:
        return slots["insert"](out, handle, tag, direct, key_bytes,
                               value, arg7, 0, 0, 0)
    stored_len = slots["value_length"](record, consumed + length)
    new_len = len(value["data"])
    if new_len > stored_len:
        return slots["insert"](out, handle, tag, direct, key_bytes,
                               value, arg7, 0, 0, 0)
    # In-place update: re-encode the new value length at the
    # value position, then memcpy the new value over the old
    # one (the new value fits, so it fully covers the old).
    pos = consumed + length
    old_varint_len = len(varint_encode(stored_len))
    new_record = (record[:pos] + varint_encode(new_len) + value["data"]
                  + record[pos + old_varint_len + stored_len:])
    bucket = slots["bucket"](handle, key_bytes)
    slots["wrlock"](bucket)
    handle["record"] = new_record
    if handle.get("slot50") is not None:
        slots["notify"](handle["slot50"], 1, 0x27)
    value_end = pos + len(varint_encode(new_len)) + new_len
    if arg7 is None:
        slots["resolve"](handle, None, key_bytes, value, value_end,
                         trailer & 0xFF, trailer >> 8)
        out.code, out.code2, out.msg = 0, 0, None
    else:
        fold = [arg7[0]]
        hash_combine(fold, tag.to_bytes(8, "little"), 8,
                     (trailer >> 8).to_bytes(8, "little"), 8,
                     slots["hash64"], seed=SIBLING_FOLD_SEED)
        slots["resolve"](handle, fold[0], key_bytes, value, value_end,
                         trailer & 0xFF, trailer >> 8)
        slots["validate"](out, handle, record, trailer >> 8, value,
                          value_end)
    slots["unlock"](bucket)
    return out


def post_hook(owner, slots):
    """Post-write hook 0x5fb6a60..0x5fb6bbf (contract-level).
    slots: slot30() -> object; flush_once(obj) (0x5ed88c0);
    check_fn(obj) -> bool (0x5f13440); size_fn(obj, total) ->
    int (0x5f13430); slot78(obj) -> int; flush(obj, arg)
    (0x5f44db0)."""
    _exact_dict(owner, "owner")
    _exact_dict(slots, "slots")
    if owner.get("f18"):
        state = slots["slot30"]()
        if state.get("field_c68") == 1:
            # lock cmpxchg 1 -> 2: only the thread that wins
            # the swap runs the once-flush.
            state["field_c68"] = 2
            slots["flush_once"](owner["f18"])
    if owner.get("f20"):
        p = slots["slot30"]()
        limit = p.get("field_5f8", 0)
        if limit == 0:
            return
        if not slots["check_fn"](p.get("field_8f0")):
            return
        state = p.get("state_8e8", {})
        total = (slots["slot78"](state.get("f_a50"))
                 + slots["slot78"](state.get("f_a58"))
                 + state.get("f_a00", 0))
        total += slots["size_fn"](p.get("field_8f0"), total)
        if total < limit:
            return
        if p.get("field_8f1", 0) == 0:
            # lock cmpxchg 0 -> 1: only the thread that wins
            # the swap runs the threshold flush.
            p["field_8f1"] = 1
            slots["flush"](owner["f20"], p)


def _produce(owner, arg3, arg4, arg5, arg7, slots, handle):
    """The code-1 produce path at 0x5fc6468: build a
    rocksdb::SnapshotImpl (vtable 0x64c92d0, tag = the owner's
    +0x8, flag 1) and a 0x90-byte request, resolve the produce
    pointer through virtual slot 0x28 (or slot 0x3e8 when it
    is null), call virtual slot 0xe8, then dispatch on the
    handle's +0x40 function pointer. Returns the err Status
    that the shared tail then processes. When the produce
    object or the +0x30 field is missing, the default outcome
    is Status code 3."""
    _exact_dict(owner, "owner")
    if type(arg3) is bool or type(arg3) is float or (isinstance(arg3, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg3) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg3 must be exact")
    if type(arg4) is bool or type(arg4) is float or (isinstance(arg4, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg4) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg4 must be exact")
    if type(arg5) is bool or type(arg5) is float or (isinstance(arg5, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg5) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg5 must be exact")
    if type(arg7) is bool or type(arg7) is float or (isinstance(arg7, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg7) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg7 must be exact")
    _exact_dict(slots, "slots")
    if type(handle) is bool or type(handle) is float or (isinstance(handle, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(handle) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("handle must be exact")
    if owner.get("f40") is None or owner.get("f30"):
        return Status(3, 0, None)
    snapshot = {"vtable": SNAPSHOT_VTABLE, "tag": owner.get("count8", 0),
                "flag": 1, "typeinfo": SNAPSHOT_TYPEINFO,
                "typeinfo_ptr": SNAPSHOT_TYPEINFO_PTR,
                "slots": SNAPSHOT_VTABLE_SLOTS}
    request = produce_request_init()
    request["snapshot"] = snapshot
    request["str_a"] = b""  # the -0xe0 string (first byte 0)
    request["str_b"] = b""  # the -0x100 string (first byte 0)
    key_slot = b""  # the -0x110 string (points at -0x100)
    p = slots["slot28"](owner["opts10"])
    if p is None:
        p = slots["slot3e8"](owner["f40"])
    produce = slots["slot_e8"](owner["f40"], request, p, arg4, key_slot)
    if produce.code > 1:
        result = Status(produce.code, produce.code2, None)
        if produce.msg is not None:
            slot = [None]
            strdup_into(slot, produce.msg)
            result.msg = slot[0]
        return result
    # Code <= 1: the err Status is cleared and the +0x40
    # function pointer is called. Code 0 passes the key-slot
    # string and its size; code 1 passes nulls.
    fn = slots["slot40_fn"]
    if produce.code == 0:
        string_arg, int_arg = key_slot, 0
    else:
        string_arg, int_arg = None, None
    ret = fn(string_arg, int_arg, arg5, request["str_a"])
    if ret == 0:
        return Status(0, 0, None)
    # Return 1 or 2: re-insert the record with the value struct
    # built from the string/int pair the return selects (1:
    # the key-slot string; 2: the request's str_a). The
    # hash-combine's first cell is *arg7 when arg7 is given;
    # with a null arg7 the combine is skipped and the insert's
    # stack arguments are all zero. The insert's type argument
    # is 1 in both cases.
    if ret == 1:
        pair = (key_slot, 0)
    else:
        pair = (request["str_a"], 0)
    if arg7 is not None:
        combined = [arg7[0]]
        hash_combine(combined, arg5["data"], arg5["len8"],
                     pair[0], pair[1], slots["hash64"])
        insert_arg7 = combined
    else:
        insert_arg7 = None
    value_struct = {"string": pair[0], "int": pair[1]}
    insert_status = Status()
    slots["record_insert"](insert_status, handle, owner.get("count8", 0),
                           1, arg4, value_struct, insert_arg7, 0, 0, 0)
    if insert_status.code == 0 and handle.get("slot50") is not None:
        slots["notify"](handle["slot50"], 1, 0x25)
    return insert_status


def record_write_caller(out, owner, arg3, arg4, arg5, direct, arg7, slots):
    """Record-write caller 0x5fc6070..0x5fc6e8b.
    owner: {"b1": closed flag, "a0": delegate object or None,
    "b0": flag byte, "count8": tag, "opts10": options object,
    "f18"/"f20": post-hook objects, "f28": flag, "f30": limit,
    "f38": register value, "f48": map present, "f49": map
    initialised, "f60": one-element list or None, "f101":
    hashmap skipped, "f102": hashmap initialised, "map70":
    RbMap, "hashmap110": HashMap, "f40": produce object}.
    arg4/arg5: {"data": bytes, "len8": int} slices. slots:
    the validate/fallback/hash64/slot20/sibling_write/
    record_write/record_insert/post_hook/check/produce/
    slot28/slot3e8/slot_e8/slot40_fn callables, plus an
    optional on_complete callback (the -0x88 slot, never
    written in the function: its construction site is not
    pinned, so it defaults to unset)."""
    _exact_obj(out, "out")
    _exact_dict(owner, "owner")
    if type(arg3) is bool or type(arg3) is float or (isinstance(arg3, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg3) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg3 must be exact")
    if type(arg4) is bool or type(arg4) is float or (isinstance(arg4, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg4) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg4 must be exact")
    if type(arg5) is bool or type(arg5) is float or (isinstance(arg5, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg5) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg5 must be exact")
    if type(direct) is bool or type(direct) is float or (isinstance(direct, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(direct) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("direct must be exact")
    if type(arg7) is bool or type(arg7) is float or (isinstance(arg7, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg7) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg7 must be exact")
    _exact_dict(slots, "slots")
    result = _record_write_caller_inner(owner, arg3, arg4, arg5,
                                        direct, arg7, slots)
    status_move(out, result)
    if slots.get("on_complete") is not None:
        slots["on_complete"](3)
    return out


def _record_write_caller_inner(owner, arg3, arg4, arg5, direct, arg7, slots):
    _exact_dict(owner, "owner")
    if type(arg3) is bool or type(arg3) is float or (isinstance(arg3, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg3) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg3 must be exact")
    if type(arg4) is bool or type(arg4) is float or (isinstance(arg4, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg4) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg4 must be exact")
    if type(arg5) is bool or type(arg5) is float or (isinstance(arg5, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg5) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg5 must be exact")
    if type(direct) is bool or type(direct) is float or (isinstance(direct, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(direct) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("direct must be exact")
    if type(arg7) is bool or type(arg7) is float or (isinstance(arg7, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg7) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg7 must be exact")
    _exact_dict(slots, "slots")
    # Closed path: delegate and return.
    if owner.get("b1") and owner.get("a0") is not None:
        st = Status()
        fallback(st, owner["a0"], arg3, arg4, arg5, slots["hash64"])
        return st
    # Validation.
    err = Status()
    if not validate(owner, err, slots):
        if err.code != 0:
            return err
        if owner.get("a0") is not None:
            fb = Status()
            fallback(fb, owner["a0"], arg3, arg4, arg5, slots["hash64"])
            if fb.code != 0:
                return fb
            if slots["check"](owner, arg3, arg4) == owner.get("b0", 0):
                owner["count8"] = owner.get("count8", 0) + 1
            return err
        if owner.get("b0", 0) == 0:
            owner["count8"] = owner.get("count8", 0) + 1
        return err
    handle = slots["slot20"]()
    if handle.get("flag31"):
        if handle.get("slot40") is None or direct != 1:
            st = Status()
            slots["sibling_write"](st, handle, owner.get("count8", 0),
                                   direct, arg4, arg5, arg7)
            return _common_tail_status(owner, arg3, arg4, arg5, slots, st)
        st = Status()
        slots["record_write"](st, handle, owner.get("count8", 0),
                              direct, arg4, arg5, arg7)
        if st.code == 1:
            st = _produce(owner, arg3, arg4, arg5, arg7, slots, handle)
        return _common_tail_status(owner, arg3, arg4, arg5, slots, st)
    # Fresh handle: hashmap find-or-insert, then the std::map
    # insert, then the record insert.
    if owner.get("f101"):
        hashmap_slot = None
    else:
        if not owner.get("f102"):
            owner["hashmap110"] = HashMap()
            owner["f102"] = True
        hashmap_slot = hashmap_find_or_insert(owner["hashmap110"],
                                              handle["id"])
    if owner.get("f48"):
        if not owner.get("f49"):
            owner["map70"] = RbMap()
            owner["f49"] = True
        node = map_insert(owner["map70"], handle["id"])
        node_value = node["value"]
    else:
        node_value = 0x28
    st = Status()
    slots["record_insert"](st, handle, owner.get("count8", 0), direct,
                           arg4, arg5, arg7, owner.get("f49", 0),
                           node_value, hashmap_slot)
    return _common_tail_status(owner, arg3, arg4, arg5, slots, st)


def _common_tail_status(owner, arg3, arg4, arg5, slots, st):
    """The shared tail as a Status (the move into the caller's
    out happens in record_write_caller)."""
    _exact_dict(owner, "owner")
    if type(arg3) is bool or type(arg3) is float or (isinstance(arg3, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg3) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg3 must be exact")
    if type(arg4) is bool or type(arg4) is float or (isinstance(arg4, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg4) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg4 must be exact")
    if type(arg5) is bool or type(arg5) is float or (isinstance(arg5, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg5) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg5 must be exact")
    _exact_dict(slots, "slots")
    _exact_obj(st, "st")
    if st.code == 0x0D:
        if owner.get("b0", 0) != 0:
            owner["count8"] = owner.get("count8", 0) + 1
        return st
    if st.code == 0:
        if owner.get("b0", 0) == 0:
            owner["count8"] = owner.get("count8", 0) + 1
        post_hook(owner, slots)
        if owner.get("a0") is not None:
            fb = Status()
            fallback(fb, owner["a0"], arg3, arg4, arg5, slots["hash64"])
            return fb
        return st
    return st
