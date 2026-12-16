#!/usr/bin/env python3
"""Node #115 `rocksdb::crc32c` slow-path reconstruction.

Reconstructs two vendored RocksDB functions from the node #115 binary
(artifact SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):

* `rocksdb::crc32c::ExtendImpl<Slow_CRC32>` at 0x61c21d0..0x61c23b9
  (489 bytes, census node115-vendor-61c21d0, body SHA-256
  84b07761adc5476aeaa34ab231b330bd77f0b1fca654c2b6772f752d38d704a8):
  the table-driven CRC-32C (Castagnoli, reflected poly 0x82f63b78) extend.
  Byte-at-a-time prologue to a 16-byte boundary, slicing-by-4 main loop
  (16 bytes, then 8 bytes per round), byte-at-a-time tail. The four
  256-entry tables live in .rodata at 0x97cee0 (T3), 0x97d2e0 (T2),
  0x97d6e0 (T1), 0x97dae0 (T0); T0 is the standard CRC-32C base table
  and T_k is T0 advanced by k zero bytes (verified for all 256 entries).
* `rocksdb::crc32c::Crc32cCombine` at 0x61c2600..0x61c26c9 (201 bytes,
  census node115-vendor-61c2600, body SHA-256
  09b69c91e274c5adf31eb408cf6a7fc004f4db177f34b61dc053cff1b8b4480c):
  combine(crc1, crc2, len2) == crc2 ^ advance_raw(crc1, 8*len2), where
  advance_raw is the reflected one-bit CRC step. The binary implements
  the advance with a 62-entry .rodata table at 0x97cde0 (entry[0] is the
  polynomial; the inner loop multiplies the state by x^(32*2^p) for each
  set bit p of len2>>2) plus a slow path for len2 % 4 != 0 that advances
  by the remainder through the public Extend entry.

The public `crc32c::Extend` entry is the 16-byte stub at 0x61c25f0, which
jumps through the BSS function pointer at 0x6508908. The only writer of
that slot in .text is the init function at 0x61c26d0..0x61c26e3, which
stores the address of ExtendImpl (0x61c21d0); the fast CRC-32C path is
unavailable on this binary (IsFastCrc32Supported at 0x61c2400 returns
"Not supported on x86", reconstructed in an earlier packet), so the slow
path is the live Extend. Which initializer calls 0x61c26d0 is not
established (no direct E8 caller; not in .init_array) and is recorded
as an unknown in the packet.

Degenerate case, verified against the disassembly and both models:
Crc32cCombine(crc1, crc2, 0) returns crc1 ^ crc2 -- there is no len2==0
early return. The three in-binary call sites always pass crc2 equal to
Extend(0, buf, len2), which is 0 when len2==0, so the result is correct
there; a caller passing an arbitrary crc2 with len2==0 would get
crc1^crc2 instead of crc1.

All arithmetic is over GF(2) with the reflected Castagnoli polynomial.
No binary is executed; the models below are checked against each other
and against the published CRC-32C check value.
"""

import hashlib
import json
import struct
from pathlib import Path

POLY = 0x82F63B78
MASK32 = 0xFFFFFFFF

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
    _exact_tuple(COMBINE_TABLE, "combine table")
    _exact_pinned(COMBINE_TABLE, "combine table")
    _exact_tuple(COMBINE_TABLE_FULL, "combine table full")
    _exact_pinned(COMBINE_TABLE_FULL, "combine table full")
    _exact_int(COMBINE_TABLE_VA, "combine table va", 1 << 512, -(1 << 512))
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(POLY, "poly", 1 << 512, -(1 << 512))
    _exact_dict(TABLE_VAS, "table vas")
    _exact_pinned(TABLE_VAS, "table vas")
    _exact_list(_T0, " t0")
    _exact_pinned(_T0, " t0")
    _exact_list(_T1, " t1")
    _exact_pinned(_T1, " t1")
    _exact_list(_T2, " t2")
    _exact_pinned(_T2, " t2")
    _exact_list(_T3, " t3")
    _exact_pinned(_T3, " t3")

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _dword(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    return _exact(value, name, MASK32)


def _count(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int or value < 0:
        raise ValueError("%s must be an exact count" % name)
    return value


def _bytes_like(value, name):
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact bytes-like buffer")
    _exact_str(name, "name")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, memoryview):
        return value.tobytes()
    raise ValueError("%s must be a bytes-like buffer" % name)


ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
CENSUS_PATH = (
    "research/work-items/RE-002-node115-vendor-census/census.json"
)

# .rodata tables (verified against work/hl-node-115.bin; SHA-256 in the packet).
TABLE_VAS = {
    "t3": 0x97CEE0,
    "t2": 0x97D2E0,
    "t1": 0x97D6E0,
    "t0": 0x97DAE0,
}
COMBINE_TABLE_VA = 0x97CDE0

# The 32-entry combine table, extracted from .rodata at 0x97cde0.
# Entry 0 is the polynomial; entry[i] is the polynomial for x^(32*2^i).
# The packet stores the raw bytes (crc32c_combine_table115.bin, SHA-256
# 972d7728fced25b6a41f9631128f65353fb9328c7db55b469b3559f1e196afea).
COMBINE_TABLE = (
    0x82F63B78, 0x6EA2D55C, 0x18B8EA18, 0x510AC59A, 0xB82BE955, 0xB8FDB1E7,
    0x88E56F72, 0x74C360A4, 0xE4172B16, 0x0D65762A, 0x35D73A62, 0x28461564,
    0xBF455269, 0xE2EA32DC, 0xFE7740E6, 0xF946610B, 0x3C204F8F, 0x538586E3,
    0x59726915, 0x734D5309, 0xBC1AC763, 0x7D0722CC, 0xD289CABE, 0xE94CA9BC,
    0x05B74F3F, 0xA51E1F42, 0x40000000, 0x20000000, 0x08000000, 0x00800000,
    0x00008000, 0x82F63B78,
)


# The qword shift at 0x61c2632 leaves 62 possible bit positions.
# At 0x97ce60 the next 30 entries repeat indices 1 through 30.
COMBINE_TABLE_FULL = COMBINE_TABLE + COMBINE_TABLE[1:31]


def _step(state):
    """One reflected CRC-32C bit step (advance the raw state by one bit)."""
    _exact_int(state, "state", 1 << 512, -(1 << 512))
    state = _dword(state, "crc state")
    return (state >> 1) ^ (POLY if state & 1 else 0)


def advance_raw(state, n_bits):
    """Advance the raw (pre/post-inversion-free) CRC state by n_bits."""
    _exact_int(state, "state", 1 << 512, -(1 << 512))
    _exact_int(n_bits, "n_bits", 1 << 512, -(1 << 512))
    state = _dword(state, "crc state")
    for _ in range(_count(n_bits, "bit count")):
        state = _step(state)
    return state & MASK32


def _apply_operator(op, value):
    """Apply a GF(2)-linear advance operator (32 basis images) to a state."""
    if type(op) not in (list, tuple):
        raise ValueError("op must be an exact list or tuple")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _dword(value, "crc state")
    out = 0
    j = 0
    while value:
        if value & 1:
            out ^= op[j]
        value >>= 1
        j += 1
    return out & MASK32


_OP_POWERS = None


def _advance_operators():
    """Advance-by-2^k-bits operators for k = 0..63, built by squaring."""
    _exact_tables()
    global _OP_POWERS
    if _OP_POWERS is not None:
        return _OP_POWERS
    op1 = tuple(_step(1 << j) for j in range(32))
    ops = [op1]
    for _ in range(63):
        prev = ops[-1]
        ops.append(tuple(_apply_operator(prev, prev[j]) for j in range(32)))
    _OP_POWERS = ops
    return ops


def advance_raw_fast(state, n_bits):
    """Advance the raw CRC state by n_bits, via operator squaring.

    Exactly equal to advance_raw (checked in the tests); only faster, so
    large advances (e.g. 32*2^31 bits) stay computable.
    """
    _exact_int(state, "state", 1 << 512, -(1 << 512))
    _exact_int(n_bits, "n_bits", 1 << 512, -(1 << 512))
    state = _dword(state, "crc state")
    n_bits = _count(n_bits, "bit count")
    ops = list(_advance_operators())
    k = 0
    while n_bits:
        # Extend the operator powers past 2^63 bits on demand, so
        # a wrapped qword len2 (8*len2 up to 2^67 bits) advances
        # exactly as the transliteration's table walk does.
        while k >= len(ops):
            prev = ops[-1]
            ops.append(tuple(_apply_operator(prev, image)
                             for image in prev))
        if n_bits & 1:
            state = _apply_operator(ops[k], state)
        n_bits >>= 1
        k += 1
    return state & MASK32


def base_table():
    """The standard CRC-32C base table T0, generated from the polynomial."""
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = _step(crc)
        table.append(crc)
    return table


def slice_tables():
    """T0..T3: T_k is T0 advanced by k zero bytes (verified vs .rodata)."""
    t0 = base_table()
    tables = [t0]
    for k in (1, 2, 3):
        tables.append([advance_raw(v, 8 * k) for v in t0])
    return tables  # [T0, T1, T2, T3]


_T0, _T1, _T2, _T3 = slice_tables()


def _slice4(word):
    """One slicing-by-4 round: tables over the four bytes of word."""
    _exact_int(word, "word", 1 << 512, -(1 << 512))
    word = _dword(word, "slice word")
    return (
        _T3[word & 0xFF]
        ^ _T2[(word >> 8) & 0xFF]
        ^ _T1[(word >> 16) & 0xFF]
        ^ _T0[(word >> 24) & 0xFF]
    )


def extend(crc, data, data_addr=0x1000):
    """Transliteration of ExtendImpl<Slow_CRC32> at 0x61c21d0.

    ``data_addr`` is the address the buffer would sit at; only its
    alignment matters (the prologue runs byte-at-a-time up to the next
    16-byte boundary). The observable result is alignment-independent.
    """
    _exact_int(crc, "crc", 1 << 512, -(1 << 512))
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact bytes-like buffer")
    _exact_int(data_addr, "data_addr", 1 << 512, -(1 << 512))
    _exact_tables()
    crc = _dword(crc, "crc")
    data = _bytes_like(data, "data")
    data_addr = _exact(data_addr, "data address")
    state = (~crc) & MASK32
    n = len(data)
    i = 0
    # Prologue: byte-at-a-time until the pointer is 16-byte aligned,
    # or the end is reached (0x61c21d0..0x61c221d).
    align_up = (data_addr + 15) & ~15
    if data_addr + n >= align_up and data_addr != align_up:
        while i < n and (data_addr + i) != align_up:
            state = _T0[(state ^ data[i]) & 0xFF] ^ (state >> 8)
            state &= MASK32
            i += 1
    # Main loop: 16 bytes per round (0x61c2250..0x61c22f9).
    while n - i > 15:
        w0, w1, w2, w3 = struct.unpack_from("<4I", data, i)
        x = _slice4(state ^ w0) ^ w1
        x = _slice4(x) ^ w2
        x = _slice4(x) ^ w3
        state = _slice4(x)
        i += 16
    # Middle loop: 8 bytes per round (0x61c2328..0x61c2385).
    while n - i > 7:
        w0, w1 = struct.unpack_from("<2I", data, i)
        x = _slice4(state ^ w0) ^ w1
        state = _slice4(x)
        i += 8
    # Tail: byte-at-a-time (0x61c2398..0x61c23b3).
    while i < n:
        state = _T0[(state ^ data[i]) & 0xFF] ^ (state >> 8)
        state &= MASK32
        i += 1
    return (~state) & MASK32


def extend_bitref(crc, data):
    """Independent reference: bit-by-bit CRC-32C with pre/post inversion."""
    _exact_int(crc, "crc", 1 << 512, -(1 << 512))
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact bytes-like buffer")
    crc = _dword(crc, "crc")
    data = _bytes_like(data, "data")
    state = (~crc) & MASK32
    for byte in data:
        state ^= byte
        for _ in range(8):
            state = _step(state)
    return (~state) & MASK32


def _combine_inner(state, table_value):
    """One 32-iteration matrix step of Crc32cCombine (0x61c2660..0x61c2687).

    Returns (new_state, advanced_state): new_state is state multiplied by
    x^(32*2^p) for the table entry, advanced_state is state advanced by
    32 bits. The two agree with advance_raw(state, 32*2^p) and
    advance_raw(state, 32) respectively (checked in the tests).
    """
    _exact_int(state, "state", 1 << 512, -(1 << 512))
    _exact_int(table_value, "table_value", 1 << 512, -(1 << 512))
    eax = _dword(state, "crc state")
    acc = 0
    value = _dword(table_value, "table value")
    for _ in range(32):
        old = eax
        top = (value >> 31) & 1
        value = (value * 2) & MASK32
        eax = _step(old)
        if top:
            acc ^= old
    return acc & MASK32, eax


def combine_translit(crc1, crc2, len2):
    """Transliteration of Crc32cCombine at 0x61c2600."""
    _exact_int(crc1, "crc1", 1 << 512, -(1 << 512))
    _exact_int(crc2, "crc2", 1 << 512, -(1 << 512))
    _exact_int(len2, "len2", 1 << 512, -(1 << 512))
    crc1 = _dword(crc1, "crc1")
    crc2 = _dword(crc2, "crc2")
    len2 = _exact(len2, "len2")
    acc = crc1
    if len2 & 3:
        # Slow path (0x61c26ae..0x61c26bf): ~Extend(~crc1, zeros, len2&3).
        acc = (~extend((~crc1) & MASK32, bytes(len2 & 3))) & MASK32
    remaining = len2 >> 2
    index = 0
    while remaining:
        tz = (remaining & -remaining).bit_length() - 1
        remaining >>= tz
        index += tz
        acc, _ = _combine_inner(acc, COMBINE_TABLE_FULL[index])
        index += 1
        remaining >>= 1
    return (crc2 ^ acc) & MASK32


def combine(crc1, crc2, len2):
    """Independent model: crc2 ^ advance_raw(crc1, 8*len2).

    Computed with advance_raw_fast, which is exactly advance_raw by
    operator squaring (checked against the one-bit-step advance in the
    tests); the naive loop is infeasible for large len2.
    """
    _exact_int(crc1, "crc1", 1 << 512, -(1 << 512))
    _exact_int(crc2, "crc2", 1 << 512, -(1 << 512))
    _exact_int(len2, "len2", 1 << 512, -(1 << 512))
    _exact_tables()
    crc1 = _dword(crc1, "crc1")
    crc2 = _dword(crc2, "crc2")
    # len2 is a size_t: a negative spelling wraps to the qword
    # length, and the bit advance is the exact 8*len2 (not
    # masked), agreeing with combine_translit on every spelling.
    len2 = _exact(len2, "len2")
    return (crc2 ^ advance_raw_fast(crc1, 8 * len2)) & MASK32


def census_targets():
    """Body SHA-256 targets for the two functions from the vendor census."""
    _exact_tables()
    root = Path(__file__).resolve().parents[1]
    census = json.loads((root / CENSUS_PATH).read_text())
    out = {}
    for record in census["records"]:
        if record["start"] in (0x61C21D0, 0x61C2600):
            out[record["start"]] = record["target_body_sha256"]
    return out


def verify_binary(binary_path):
    """Check the two FDE bodies hash to the census targets."""
    _exact_path_or_text(binary_path, "binary_path")
    binary = Path(binary_path).read_bytes()
    # .text file offset is VA - 0x1000 (second LOAD segment).
    results = {}
    for start, end in ((0x61C21D0, 0x61C23B9), (0x61C2600, 0x61C26C9)):
        body = binary[start - 0x1000 : end - 0x1000]
        results[start] = hashlib.sha256(body).hexdigest()
    return results
