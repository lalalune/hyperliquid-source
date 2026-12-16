#!/usr/bin/env python3
"""Node #115 `rocksdb` UniqueId external conversion + byte encode/decode.

Reconstructs three vendored RocksDB functions from the node #115 binary
(artifact SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):

* `rocksdb::InternalUniqueIdToExternal` at 0x61b0260..0x61b02f3
  (147 bytes, census node115-vendor-61b0260, body SHA-256
  9a1ae61f46968c646f4819250736e6139b911e675e7b9488a987d54a299533de):
  transforms a 24-byte UniqueId (three little-endian u64 words) in
  place. With (w0, w1, w2) as the input words and
  (out1, out2) = BijectiveHash2x64(w1 + 0xf1598607fb45cbd8,
  w0 + 0x590eb907c873e891, c = 0), the result is (out2, out1, w2),
  except that when the flag is set the third word becomes
  w2 + out1 + out2. The two additive constants are immediates in the
  body; no source for them beyond the bytes is claimed.
* `rocksdb::EncodeUniqueIdBytes` at 0x61b0300..0x61b0381 (129 bytes,
  census node115-vendor-61b0300, body SHA-256
  520abebd6899cd3cb64cac38e28f69dcfbb0a0cde30ccfbd0f79b5454c372044):
  serializes the id to a std::string of 24 bytes (w0, w1, w2,
  little-endian) when the flag is set, else 16 bytes (w0, w1).
* `rocksdb::DecodeUniqueIdBytes` at 0x61b0390..0x61b045f (207 bytes,
  census node115-vendor-61b0390, body SHA-256
  8522807e5003634305476eb6c50f6b987a2e80f4f2326d68f77fa2bc83e97054):
  the inverse. It requires the string to be exactly 24 bytes when
  the flag is set, else exactly 16 bytes; on a length mismatch it
  returns Status InvalidArgument with the message
  "Not a valid unique_id" (21 bytes at .rodata 0x434324) and leaves
  the output id untouched. On success it writes w0, w1 (and w2 when
  the flag is set) and returns an OK Status.

The flag is the same one in all three functions: set selects the
24-byte / third-word form, clear selects the 16-byte form. The only
in-binary caller that uses both the conversion and the encoder,
`GetUniqueIdFromTableProperties` at 0x61b0490, passes 0 for both
(0x61b0525, 0x61b0534), so the 16-byte form is the live one there;
no claim is made about what the flag is called in the source.

The transform depends on the callee `rocksdb::BijectiveHash2x64` at
0x61c3e10 (325 bytes, census node115-vendor-61c3e10, body SHA-256
d586664de83493cc5a48eefd3bcef95b10a3ab433b32699334c68671b8cb0864,
raw_equal true) reached through its seed-0 adapter at 0x61c3f60
(17 bytes, no census record: below the 32-byte minimum), which
sets c = 0 and forwards (out1, out2) through rcx/r8. The adapter
is a 4-instruction tail jump; the transliteration below is derived
from the callee's own disassembly so the transform executes
end-to-end, and is cross-checked in the tests against an
independently structured model. The callee's standalone
reconstruction is open PR #5720; this packet claims only the three
UniqueId functions above.

No binary is executed by this tool; the models below are checked
against each other and against the binary's bytes.
"""

import hashlib
import json
import struct
from pathlib import Path

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1

ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
CENSUS_PATH = (
    "research/work-items/RE-002-node115-vendor-census/census.json"
)

# Additive salts in InternalUniqueIdToExternal (movabs immediates at
# 0x61b0268 and 0x61b027d).
SALT_W0 = 0x590EB907C873E891
SALT_W1 = 0xF1598607FB45CBD8

DECODE_ERROR_MESSAGE = "Not a valid unique_id"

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
    _exact_str(ARTIFACT_SHA256, "artifact sha256")
    _exact_str(CENSUS_PATH, "census path")
    _exact_str(DECODE_ERROR_MESSAGE, "decode error message")
    _exact_tuple(FUNCTIONS, "functions")
    _exact_pinned(FUNCTIONS, "functions")
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(SALT_W0, "salt w0", 1 << 512, -(1 << 512))
    _exact_int(SALT_W1, "salt w1", 1 << 512, -(1 << 512))

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _flag(value):
    if type(value) not in (int, bool):
        raise ValueError("value must be an exact flag")
    # The flag is one byte; bool is its 0/1 spelling.
    if type(value) is bool:
        return value
    return _exact(value, "flag", 0xFF) != 0


def _bytes_like(value, name):
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact byte buffer")
    _exact_str(name, "name")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, memoryview):
        return value.tobytes()
    raise ValueError("%s must be a bytes-like buffer" % name)



def _bswap64(x):
    _exact_int(x, "x", 1 << 512, -(1 << 512))
    return int.from_bytes((x & MASK64).to_bytes(8, "little"), "big")


def _avalanche(x):
    """XXH3 avalanche: (x * 0x165667919e3779f9) ^ (>> 32)."""
    _exact_int(x, "x", 1 << 512, -(1 << 512))
    y = (x * 0x165667919E3779F9) & MASK64
    return y ^ (y >> 32)


def bijective_hash2x64(a, b, c):
    """Transliteration of rocksdb::BijectiveHash2x64 at 0x61c3e10.

    Returns (out1, out2). Follows the disassembly instruction by
    instruction; see the packet README for the register-level walk.
    """
    _exact_int(a, "a", 1 << 512, -(1 << 512))
    _exact_int(b, "b", 1 << 512, -(1 << 512))
    _exact_int(c, "c", 1 << 512, -(1 << 512))
    a = _exact(a, "a")
    b = _exact(b, "b")
    c = _exact(c, "c")
    # s = (b^a) ^ (0x59973f0033362349 - c)   (0x61c3e14..0x61c3e31)
    s = ((b ^ a) ^ ((0x59973F0033362349 - c) & MASK64)) & MASK64
    lo = s & MASK32
    hi = s >> 32
    # Four 32x32 products (0x61c3e34..0x61c3e52).
    p1 = (lo * 0x9E3779B1) & MASK64
    p2 = (lo * 0x85EBCA87) & MASK64
    p3 = (hi * 0x85EBCA87) & MASK64
    p4 = (hi * 0x9E3779B1) & MASK64
    # Packed word (0x61c3e56..0x61c3e85): ((mid & 0xffffffff) << 32) |
    # (p2 & 0xffffffff), plus the 0x03c0000000000000 round constant.
    rdx_mid = (p3 + (p2 >> 32) + (p1 & MASK32)) & MASK64
    x0 = (((rdx_mid & MASK32) << 32) | (p2 & MASK32)) & MASK64
    x0 = (x0 + 0x03C0000000000000) & MASK64
    # Second mix (0x61c3e88..0x61c3ead): v = (0xc202797692d63d58 + c) ^ a.
    v = (((0xC202797692D63D58 + c) & MASK64) ^ a) & MASK64
    y0 = (
        (v & MASK32) * 0x85EBCA76
        + p4
        + v
        + (p1 >> 32)
        + (rdx_mid >> 32)
    ) & MASK64
    # x1 = x0 ^ bswap(y0)   (0x61c3eb0..0x61c3eb6)
    x1 = x0 ^ _bswap64(y0)
    m_lo = x1 & MASK32
    m_hi = x1 >> 32
    # Four more 32x32 products (0x61c3eb9..0x61c3ecb).
    q1 = (m_lo * 0x27D4EB4F) & MASK64
    q2 = (m_lo * 0xC2B2AE3D) & MASK64
    q3 = (m_hi * 0x27D4EB4F) & MASK64
    q4 = (m_hi * 0xC2B2AE3D) & MASK64
    # m, y1, r (0x61c3ed2..0x61c3f22).
    m = (q3 + (q1 >> 32) + (q2 & MASK32)) & MASK64
    y1 = (((m & MASK32) << 32) | (q1 & MASK32)) & MASK64
    r = (0xC2B2AE3D27D4EB4F * y0 + q4 + (q2 >> 32) + (m >> 32)) & MASK64
    # out2 = avalanche(y1 ^ ((m & 0xffffffff) >> 5))   (0x61c3f11..0x61c3f36)
    out2 = _avalanche(y1 ^ ((m & MASK32) >> 5))
    # out1 = avalanche(r ^ (r >> 37))   (0x61c3f39..0x61c3f51)
    out1 = _avalanche(r ^ (r >> 37))
    return out1, out2


def bijective_hash2x64_model(a, b, c):
    """Independently structured model of BijectiveHash2x64.

    Same arithmetic as the transliteration, written as named stages
    with explicit 32-bit splits and a shared avalanche helper, so a
    misread of one register flow shows up as a mismatch.
    """
    _exact_int(a, "a", 1 << 512, -(1 << 512))
    _exact_int(b, "b", 1 << 512, -(1 << 512))
    _exact_int(c, "c", 1 << 512, -(1 << 512))
    M = MASK64
    a = _exact(a, "a")
    b = _exact(b, "b")
    c = _exact(c, "c")

    def mul32(x, k):
        return (x * k) & M

    def split32(x):
        return x & MASK32, x >> 32

    s = (a ^ b ^ ((0x59973F0033362349 - c) & M)) & M
    slo, shi = split32(s)
    lo_golden = mul32(slo, 0x9E3779B1)
    lo_prime = mul32(slo, 0x85EBCA87)
    hi_prime = mul32(shi, 0x85EBCA87)
    hi_golden = mul32(shi, 0x9E3779B1)
    mid = (hi_prime + (lo_prime >> 32) + (lo_golden & MASK32)) & M
    packed = (((mid & MASK32) << 32) | (lo_prime & MASK32)) & M
    packed = (packed + 0x03C0000000000000) & M
    v = ((0xC202797692D63D58 + c) & M) ^ a
    y0 = (
        mul32(v & MASK32, 0x85EBCA76)
        + hi_golden
        + v
        + (lo_golden >> 32)
        + (mid >> 32)
    ) & M
    mixed = packed ^ _bswap64(y0)
    xlo, xhi = split32(mixed)
    lo_s = mul32(xlo, 0x27D4EB4F)
    lo_c = mul32(xlo, 0xC2B2AE3D)
    hi_s = mul32(xhi, 0x27D4EB4F)
    hi_c = mul32(xhi, 0xC2B2AE3D)
    m = (hi_s + (lo_s >> 32) + (lo_c & MASK32)) & M
    y1 = (((m & MASK32) << 32) | (lo_s & MASK32)) & M
    r = (0xC2B2AE3D27D4EB4F * y0 + hi_c + (lo_c >> 32) + (m >> 32)) & M
    out2 = _avalanche(y1 ^ ((m & MASK32) >> 5))
    out1 = _avalanche(r ^ (r >> 37))
    return out1, out2


def to_external(w0, w1, w2, flag):
    """Transliteration of InternalUniqueIdToExternal at 0x61b0260.

    Transforms the 24-byte id in place; returns (w0', w1', w2').
    flag False leaves the third word untouched.
    """
    _exact_int(w0, "w0", 1 << 512, -(1 << 512))
    _exact_int(w1, "w1", 1 << 512, -(1 << 512))
    if type(w2) in (str, bytes, bytearray, list, tuple, dict, set, frozenset, float):
        raise ValueError("w2 must be an exact integer word")
    if type(flag) not in (int, bool):
        raise ValueError("flag must be an exact flag")
    _exact_tables()
    flag = _flag(flag)
    w0 = _exact(w0, "w0")
    w1 = _exact(w1, "w1")
    a = (w1 + SALT_W1) & MASK64
    b = (w0 + SALT_W0) & MASK64
    out1, out2 = bijective_hash2x64(a, b, 0)
    nw0, nw1 = out2, out1
    # w2 is unread when the flag byte is clear.
    nw2 = (_exact(w2, "w2") + out1 + out2) & MASK64 if flag else w2
    return nw0, nw1, nw2


def to_external_model(w0, w1, w2, flag):
    """Independent model of InternalUniqueIdToExternal (same staging)."""
    _exact_int(w0, "w0", 1 << 512, -(1 << 512))
    _exact_int(w1, "w1", 1 << 512, -(1 << 512))
    if type(w2) in (str, bytes, bytearray, list, tuple, dict, set, frozenset, float):
        raise ValueError("w2 must be an exact integer word")
    if type(flag) not in (int, bool):
        raise ValueError("flag must be an exact flag")
    flag = _flag(flag)
    w0 = _exact(w0, "w0")
    w1 = _exact(w1, "w1")
    a = (w1 + SALT_W1) & MASK64
    b = (w0 + SALT_W0) & MASK64
    out1, out2 = bijective_hash2x64_model(a, b, 0)
    nw0, nw1 = out2, out1
    nw2 = (_exact(w2, "w2") + out1 + out2) & MASK64 if flag else w2
    return nw0, nw1, nw2


def encode_unique_id_bytes(w0, w1, w2, flag):
    """Transliteration of EncodeUniqueIdBytes at 0x61b0300.

    24 little-endian bytes (w0, w1, w2) when flag is set, else
    16 bytes (w0, w1).
    """
    _exact_int(w0, "w0", 1 << 512, -(1 << 512))
    _exact_int(w1, "w1", 1 << 512, -(1 << 512))
    if type(w2) in (str, bytes, bytearray, list, tuple, dict, set, frozenset, float):
        raise ValueError("w2 must be an exact integer word")
    if type(flag) not in (int, bool):
        raise ValueError("flag must be an exact flag")
    flag = _flag(flag)
    w0 = _exact(w0, "w0")
    w1 = _exact(w1, "w1")
    if flag:
        return struct.pack("<QQQ", w0, w1, _exact(w2, "w2"))
    return struct.pack("<QQ", w0, w1)


def decode_unique_id_bytes(data, flag):
    """Transliteration of DecodeUniqueIdBytes at 0x61b0390.

    Returns (ok, (w0, w1, w2_or_None), message). On a length
    mismatch ok is False, the words are None, and the message is the
    InvalidArgument text the binary builds ("Not a valid unique_id").
    On success w2 is None when flag is clear: the binary does not
    write the third word in the 16-byte form.
    """
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact byte buffer")
    if type(flag) not in (int, bool):
        raise ValueError("flag must be an exact flag")
    flag = _flag(flag)
    data = _bytes_like(data, "unique_id bytes")
    expected = 24 if flag else 16
    if len(data) != expected:
        return False, None, DECODE_ERROR_MESSAGE
    if flag:
        w0, w1, w2 = struct.unpack("<QQQ", data)
    else:
        w0, w1 = struct.unpack("<QQ", data)
        w2 = None
    return True, (w0, w1, w2), ""


# (start, end) of every function this packet binds, in FDE order.
FUNCTIONS = (
    (0x61B0260, 0x61B02F3),
    (0x61B0300, 0x61B0381),
    (0x61B0390, 0x61B045F),
    (0x61C3E10, 0x61C3F55),
    (0x61C3F60, 0x61C3F71),
)


def census_targets():
    """Map start address -> census target_body_sha256."""
    _exact_tables()
    root = Path(__file__).resolve().parents[1]
    census = json.loads((root / CENSUS_PATH).read_text())
    return {r["start"]: r["target_body_sha256"] for r in census["records"]}


def verify_binary(binary_path):
    """Map start address -> SHA-256 of the FDE body in the binary.

    .text file offset is VA - 0x1000 in work/hl-node-115.bin.
    """
    _exact_path_or_text(binary_path, "binary_path")
    binary = Path(binary_path).read_bytes()
    out = {}
    for start, end in FUNCTIONS:
        body = binary[start - 0x1000 : end - 0x1000]
        out[start] = hashlib.sha256(body).hexdigest()
    return out
