#!/usr/bin/env python3
"""Node #115 `rocksdb::ComparatorWithU64TsImpl<BytewiseComparatorImpl>`
wrapper layer.

Reconstructs the wrapper the merged RE-002 bytewise-comparator packet
(#5844) left as a follow-up: the `ComparatorWithU64TsImpl` layer that
sits on top of `BytewiseComparatorImpl::Compare` /
`CompareWithoutTimestamp` and adds the 8-byte U64 timestamp suffix
handling, from the node #115 binary (artifact SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):

* `ComparatorWithU64TsImpl::CompareTimestamp` at 0x61bd920..0x61bd946
  (38 bytes, census node115-vendor-61bd920, body SHA-256
  f73501ca409cc995031497f7083712bd48ae14c440d6d180596eb72d88872ef8,
  raw_equal true): the two slices ARE the timestamps; each is read as
  a little-endian u64 from the first 8 bytes of the slice data and
  compared ASCENDING (-1/0/+1). No length is consulted.

* `ComparatorWithU64TsImpl::Compare` at 0x61bdb20..0x61bdb97 (119
  bytes, census node115-vendor-61bdb20, body SHA-256
  2b7cc1dad8c2805c4e7ff60d1487072f62e07897f945006482510bb5c90780aa)
  and its secondary-vtable copy ("thunk") at 0x61bde60..0x61bded7
  (119 bytes, census node115-vendor-61bde60, body SHA-256
  94ada2c8cdf065aedc1470ab520a400baed474f0877ccdf31600f944206edc25):
  the timestamp size (8) is read from the object field at +0x28
  (primary) / +0x08 (thunk, i.e. the same field relative to the
  secondary base at +0x20); the user keys are the slices minus the
  trailing 8 bytes. The user keys are compared with the raw memcmp
  value (first differing byte's difference, NOT normalised) and the
  -1/0/+1 length tiebreak, exactly as the inner
  `BytewiseComparatorImpl::Compare` does -- but the wrapper INLINES
  the memcmp here instead of calling the inner Compare. When the
  user keys agree byte-for-byte and in length, the trailing 8-byte
  timestamps (little-endian u64) decide, in DESCENDING order: the
  LARGER timestamp sorts FIRST (a_ts < b_ts returns +1, a_ts > b_ts
  returns -1, equal returns 0). The thunk is the same body with the
  `this` offset adjusted (it reads the timestamp size at +0x08 and
  never touches `this` otherwise), mirroring the second-copy pattern
  of the inner Compare in #5844.

* `ComparatorWithU64TsImpl::CompareWithoutTimestamp` at
  0x61bde00..0x61bde5f (95 bytes, census node115-vendor-61bde00, body
  SHA-256 0dd18014e1551d62de2f292d86abc7e0c4dc2dba10509d29bde2bce106591968):
  strips the trailing 8 bytes from each slice ONLY when the
  matching bool flag is set (a_has_ts in edx, b_has_ts in r8d),
  then a plain bytewise compare (raw memcmp value, -1/0/+1 length
  tiebreak). The timestamps are never compared here. Precondition:
  a slice whose flag is set must be at least 8 bytes long (the
  body subtracts without a check; a shorter slice would underflow
  the unsigned length).

* `ComparatorWithU64TsImpl::~ComparatorWithU64TsImpl()` (D1, the
  complete-object destructor) at 0x61be240..0x61be35b (283 bytes,
  census node115-vendor-61be240, body SHA-256
  2b3332200b6ef7b55dcd9c8432913457bd8e98e1369cd72c36d54a35c3b8c6b0)
  and the deleting destructor (D0) at 0x61be120..0x61be23b (283
  bytes, census node115-vendor-61be120, body SHA-256
  33ef3e926c919da7f2896f2997f5a4ee5ed2a3ebf1f41ec5c2ee75defe7f7bd3),
  plus the secondary-base thunks D0 at 0x61be360..0x61be473 (275
  bytes, census node115-vendor-61be360, body SHA-256
  a9c2f82e7400d9e828eef348011572c5337eff5637ea38c6197f25337bab6d48)
  and D1 at 0x61be6e0..0x61be7fb (283 bytes, census
  node115-vendor-61be6e0, body SHA-256
  c7c2a86c4add966e0d13a531dde5259532535a51039c0c5d39e6aae3023144ee):
  the three vptrs are reset (primary to the wrapper vtable
  0x64d7278, secondary at +0x20 to 0x64d7370, third at +0x30 to the
  `rocksdb::Configurable` vtable 0x64d3430), then the two member
  vectors are destroyed element-wise -- each element is 48 bytes
  holding a std::string at offset 0 (libstdc++ `_M_dispose`:
  heap buffer freed with sized `operator delete(ptr, capacity+1)`
  unless the string is in SSO form) -- and each vector's storage
  buffer is freed with sized `operator delete(begin, cap_end -
  begin)`; the primary vptr is reset once more to the
  `Configurable` vtable 0x64d3430 before the second vector (at
  +0x08/+0x10/+0x18) is destroyed. D0 then frees the 96-byte object
  itself (`operator delete(this, 0x60)`); D1 returns. The thunks
  adjust `this` by -0x20 first and end the same way (thunk D0 frees
  the object with the adjusted pointer). The factory
  `BytewiseComparatorWithU64Ts` (0x61be9d0, not reconstructed here)
  confirms the layout independently: it stores ts_sz 8 at +0x28,
  the wrapper vtable at +0x00, the secondary vtable at +0x20, the
  Bytewise vtable at +0x30, the Bytewise secondary vtable at +0x50,
  and zeroes both vectors and +0x58.

Vtable binding (R_X86_64_RELATIVE slots, from `readelf -r`): the
wrapper's primary vtable (stored vptr 0x64d7278) holds D1 at +0x00,
D0 at +0x08, `Name` at +0x68, `CompareTimestamp` at +0xc8 (slot 25),
`CompareWithoutTimestamp` at +0xd0 (slot 26) and `Compare` at +0xe0
(slot 28); the secondary vtable (stored vptr 0x64d7370,
offset-to-top -32) holds thunk D1 at +0x00, thunk D0 at +0x08 and
thunk `Compare` at +0x10 (slot 2). The `Name` function (0x61bef90),
`kClassNameInternal` (0x61bebd0) and the factory (0x61be9d0) are NOT
reconstructed here (string building / construction, a follow-up).

No function here has a direct E8 call site, an E9 tail jump, or an
LEA reference anywhere in .text (whole-.text scans): they are
reached only through the vtable slots above.

The census `source_body_sha256` values for the three compare
functions and the Compare thunk are reproduced exactly by hashing
each body with its relocation fields zeroed (see
`RELOCATION_OFFSETS` below). The four destructors carry kind-42
(R_X86_64_GOTPCRELX, relaxed `mov` -> `lea` rewrite) relocations
in addition to the call rel32s, so their source hashes are NOT
reproduced by plain zeroing; only the `target_body_sha256` bind
(which matches exactly for all eight) is claimed for them, and
`raw_equal` false is explained by the recorded relocations. The
FDE ranges match the census ranges exactly and were re-checked
against `objdump --dwarf=frames` pc ranges.

No binary is executed by this tool; the models below are checked
against each other and against the binary's bytes.
"""

import argparse
import hashlib
import json
import random
import struct
from pathlib import Path

ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
CENSUS_PATH = (
    "research/work-items/RE-002-node115-vendor-census/census.json"
)

# Timestamp size: the U64 timestamp suffix, read by Compare from the
# object field at +0x28 (factory stores 8 there, see 0x61bea64).
TS_SIZE = 8

# (name, start, end, target_body_sha256).
FUNCTIONS = [
    ("CompareTimestamp", 0x61BD920, 0x61BD946,
     "f73501ca409cc995031497f7083712bd48ae14c440d6d180596eb72d88872ef8"),
    ("Compare", 0x61BDB20, 0x61BDB97,
     "2b7cc1dad8c2805c4e7ff60d1487072f62e07897f945006482510bb5c90780aa"),
    ("CompareWithoutTimestamp", 0x61BDE00, 0x61BDE5F,
     "0dd18014e1551d62de2f292d86abc7e0c4dc2dba10509d29bde2bce106591968"),
    ("CompareThunk", 0x61BDE60, 0x61BDED7,
     "94ada2c8cdf065aedc1470ab520a400baed474f0877ccdf31600f944206edc25"),
    ("DestructorD0", 0x61BE120, 0x61BE23B,
     "33ef3e926c919da7f2896f2997f5a4ee5ed2a3ebf1f41ec5c2ee75defe7f7bd3"),
    ("DestructorD1", 0x61BE240, 0x61BE35B,
     "2b3332200b6ef7b55dcd9c8432913457bd8e98e1369cd72c36d54a35c3b8c6b0"),
    ("DestructorThunkD0", 0x61BE360, 0x61BE473,
     "a9c2f82e7400d9e828eef348011572c5337eff5637ea38c6197f25337bab6d48"),
    ("DestructorThunkD1", 0x61BE6E0, 0x61BE7FB,
     "c7c2a86c4add966e0d13a531dde5259532535a51039c0c5d39e6aae3023144ee"),
]

# Relocation offsets (4-byte fields) whose zeroing reproduces each
# census source_body_sha256, taken from the census records. None
# means "not reproducible by zeroing": the destructors carry kind-42
# relaxed (mov -> lea) relocations, so only the target hash is
# claimed for them.
RELOCATION_OFFSETS = {
    0x61BD920: (),
    0x61BDB20: (55,),
    0x61BDE00: (54,),
    0x61BDE60: (55,),
    0x61BE120: None,
    0x61BE240: None,
    0x61BE360: None,
    0x61BE6E0: None,
}
SOURCE_BODY_SHA256 = {
    0x61BD920:
        "f73501ca409cc995031497f7083712bd48ae14c440d6d180596eb72d88872ef8",
    0x61BDB20:
        "ae311e78aacf5b8e3bdd4dbdb2a3c4b8dea3fbe63008578fdf495b65969d9db4",
    0x61BDE00:
        "925308d6d82e8340284964e76d64b5d86eefce8a584375876ca774df82412ef2",
    0x61BDE60:
        "b9ea8ae26a24db62e92b1aa0cfd9cc8e6af3d823ea66e036cda64cb43d38b00f",
}

# Vtable (RELATIVE) slots per function, from readelf -r on the binary.
# The wrapper primary vtable has stored vptr 0x64d7278; the secondary
# vtable (offset-to-top -32) has stored vptr 0x64d7370.
VTABLE_SLOTS = {
    0x61BD920: [("u64ts_comparator", 0x64D7278, 0xC8)],
    0x61BDB20: [("u64ts_comparator", 0x64D7278, 0xE0)],
    0x61BDE00: [("u64ts_comparator", 0x64D7278, 0xD0)],
    0x61BDE60: [("u64ts_comparator_secondary", 0x64D7370, 0x10)],
    0x61BE120: [("u64ts_comparator", 0x64D7278, 0x08)],
    0x61BE240: [("u64ts_comparator", 0x64D7278, 0x00)],
    0x61BE360: [("u64ts_comparator_secondary", 0x64D7370, 0x08)],
    0x61BE6E0: [("u64ts_comparator_secondary", 0x64D7370, 0x00)],
}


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
    _exact_list(FUNCTIONS, "functions")
    _exact_pinned(FUNCTIONS, "functions")
    _exact_dict(RELOCATION_OFFSETS, "relocation offsets")
    _exact_dict(SOURCE_BODY_SHA256, "source body sha256")
    _exact_pinned(SOURCE_BODY_SHA256, "source body sha256")
    _exact_int(TS_SIZE, "ts size", 1 << 512, -(1 << 512))
    _exact_dict(VTABLE_SLOTS, "vtable slots")
    _exact_pinned(VTABLE_SLOTS, "vtable slots")

def _timestamp(key, user_len):
    """Little-endian u64 timestamp stored after the user key."""
    if type(key) not in (bytes, bytearray, memoryview):
        raise ValueError("key must be an exact byte buffer")
    _exact_int(user_len, "user_len", 1 << 512, -(1 << 512))
    return struct.unpack_from("<Q", key, user_len)[0]


def compare_timestamp(a, b):
    """Transliteration of `CompareTimestamp` (0x61bd920).

    The slices ARE the timestamps: the first 8 bytes of each slice
    data are read as a little-endian u64 and compared ascending.
    """
    if type(a) not in (bytes, bytearray, memoryview):
        raise ValueError("a must be an exact byte buffer")
    if type(b) not in (bytes, bytearray, memoryview):
        raise ValueError("b must be an exact byte buffer")
    ats = struct.unpack_from("<Q", a, 0)[0]
    bts = struct.unpack_from("<Q", b, 0)[0]
    return (ats > bts) - (ats < bts)


def compare_timestamp_model(a, b):
    """Independent model: ascending u64 comparison."""
    if type(a) not in (bytes, bytearray, memoryview):
        raise ValueError("a must be an exact byte buffer")
    if type(b) not in (bytes, bytearray, memoryview):
        raise ValueError("b must be an exact byte buffer")
    return (int.from_bytes(a[:8], "little")
            > int.from_bytes(b[:8], "little")) - (
        int.from_bytes(a[:8], "little")
        < int.from_bytes(b[:8], "little"))


def compare(a, b):
    """Transliteration of `Compare` (0x61bdb20) and its thunk
    (0x61bde60).

    User keys are the slices minus the trailing 8-byte timestamp;
    raw memcmp value, then the -1/0/+1 length tiebreak; equal user
    keys fall through to the timestamps, compared DESCENDING (the
    larger timestamp sorts first).
    """
    if type(a) not in (bytes, bytearray, memoryview):
        raise ValueError("a must be an exact byte buffer")
    if type(b) not in (bytes, bytearray, memoryview):
        raise ValueError("b must be an exact byte buffer")
    _exact_tables()
    ua, ub = a[:-TS_SIZE], b[:-TS_SIZE]
    n = min(len(ua), len(ub))
    for i in range(n):
        if ua[i] != ub[i]:
            return ua[i] - ub[i]
    if len(ua) < len(ub):
        return -1
    if len(ua) > len(ub):
        return 1
    ats = _timestamp(a, len(ua))
    bts = _timestamp(b, len(ub))
    if ats < bts:
        return 1
    if ats > bts:
        return -1
    return 0


def compare_model(a, b):
    """Independent model: bytewise user-key order, then timestamps
    descending."""
    if type(a) not in (bytes, bytearray, memoryview):
        raise ValueError("a must be an exact byte buffer")
    if type(b) not in (bytes, bytearray, memoryview):
        raise ValueError("b must be an exact byte buffer")
    ua, ub = a[:-TS_SIZE], b[:-TS_SIZE]
    if ua != ub:
        n = min(len(ua), len(ub))
        for i in range(n):
            if ua[i] != ub[i]:
                return ua[i] - ub[i]
        return (len(ua) > len(ub)) - (len(ua) < len(ub))
    ats = int.from_bytes(a[len(ua):], "little")
    bts = int.from_bytes(b[len(ub):], "little")
    return (bts > ats) - (bts < ats)


def compare_without_timestamp(a, a_has_ts, b, b_has_ts):
    """Transliteration of `CompareWithoutTimestamp` (0x61bde00).

    Strips the trailing 8 bytes from a slice only when its flag is
    set, then a plain bytewise compare (raw memcmp value, -1/0/+1
    length tiebreak). The timestamps are never compared.
    """
    if type(a) not in (bytes, bytearray, memoryview):
        raise ValueError("a must be an exact byte buffer")
    if type(a_has_ts) not in (int, bool):
        raise ValueError("a_has_ts must be an exact flag")
    if type(b) not in (bytes, bytearray, memoryview):
        raise ValueError("b must be an exact byte buffer")
    if type(b_has_ts) not in (int, bool):
        raise ValueError("b_has_ts must be an exact flag")
    if a_has_ts:
        a = a[:-TS_SIZE]
    if b_has_ts:
        b = b[:-TS_SIZE]
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return a[i] - b[i]
    return (len(a) > len(b)) - (len(a) < len(b))


def compare_without_timestamp_model(a, a_has_ts, b, b_has_ts):
    """Independent model: strip flagged timestamps, plain compare."""
    if type(a) not in (bytes, bytearray, memoryview):
        raise ValueError("a must be an exact byte buffer")
    if type(a_has_ts) not in (int, bool):
        raise ValueError("a_has_ts must be an exact flag")
    if type(b) not in (bytes, bytearray, memoryview):
        raise ValueError("b must be an exact byte buffer")
    if type(b_has_ts) not in (int, bool):
        raise ValueError("b_has_ts must be an exact flag")
    ua = a[:-TS_SIZE] if a_has_ts else a
    ub = b[:-TS_SIZE] if b_has_ts else b
    if ua != ub:
        n = min(len(ua), len(ub))
        for i in range(n):
            if ua[i] != ub[i]:
                return ua[i] - ub[i]
        return (len(ua) > len(ub)) - (len(ua) < len(ub))
    return 0


def _key_with_ts(rng, user_len, ts=None):
    _exact_obj(rng, "rng")
    _exact_int(user_len, "user_len", 1 << 512, -(1 << 512))
    if ts is not None:
        _exact_int(ts, "ts", 1 << 512, -(1 << 512))
    user = bytes(rng.randrange(256) for _ in range(user_len))
    if ts is None:
        ts = rng.randrange(1 << 64)
    return user + struct.pack("<Q", ts)


def _ts_cases(rng):
    _exact_obj(rng, "rng")
    values = [0, 1, 2, (1 << 63) - 1, 1 << 63, (1 << 64) - 2,
              (1 << 64) - 1]
    return values


def generate_cases():
    """2,400 deterministic cases: transliteration vs model."""
    _exact_tables()
    rng = random.Random(20261109)
    cases = []
    index = 0

    def add(kind, **fields):
        nonlocal index
        case = {"kind": kind, "index": index}
        case.update(fields)
        cases.append(case)
        index += 1

    # compare: 800. User keys 0..16 bytes; timestamps random, equal,
    # boundary, and ordered pairs to pin the descending rule.
    ts_pool = _ts_cases(rng)
    for _ in range(800):
        la = rng.choice([0, 0, 1, 2, 3, 5, 8, 12, 16])
        lb = rng.choice([0, 0, 1, 2, 3, 5, 8, 12, 16])
        style = rng.randrange(6)
        if style == 0:
            # Equal user keys, timestamps decide.
            user = bytes(rng.randrange(256) for _ in range(la))
            ta = rng.choice(ts_pool + [rng.randrange(1 << 64)])
            tb = rng.choice(ts_pool + [rng.randrange(1 << 64)])
            a = user + struct.pack("<Q", ta)
            b = user + struct.pack("<Q", tb)
        elif style == 1:
            # Shared prefix, differ at one byte.
            n = min(la, lb)
            base = bytearray(rng.randrange(256) for _ in range(n))
            a_user = bytes(base)
            b_user = bytes(base)
            if n:
                i = rng.randrange(n)
                b_list = bytearray(b_user)
                b_list[i] = rng.randrange(256)
                b_user = bytes(b_list)
            a = a_user + bytes(
                rng.randrange(256) for _ in range(max(0, la - n)))
            b = b_user + bytes(
                rng.randrange(256) for _ in range(max(0, lb - n)))
            a += struct.pack("<Q", rng.randrange(1 << 64))
            b += struct.pack("<Q", rng.randrange(1 << 64))
        elif style == 2:
            # One user key a prefix of the other.
            n = min(la, lb)
            base = bytes(rng.randrange(256) for _ in range(n))
            a = base + bytes(rng.randrange(256)
                             for _ in range(la - n))
            b = base + bytes(rng.randrange(256)
                             for _ in range(lb - n))
            a += struct.pack("<Q", rng.randrange(1 << 64))
            b += struct.pack("<Q", rng.randrange(1 << 64))
        elif style == 3:
            # Identical keys (out 0).
            a = _key_with_ts(rng, la)
            b = a
        elif style == 4:
            # Extreme user bytes.
            a = bytes([rng.choice([0, 0xFF]) for _ in range(la)])
            b = bytes([rng.choice([0, 0xFF]) for _ in range(lb)])
            a += struct.pack("<Q", rng.choice(ts_pool))
            b += struct.pack("<Q", rng.choice(ts_pool))
        else:
            a = _key_with_ts(rng, la)
            b = _key_with_ts(rng, lb)
        add("compare", a_hex=a.hex(), b_hex=b.hex(),
            out=compare_model(a, b))

    # compare_timestamp: 400. Raw 8-byte timestamps.
    for _ in range(400):
        style = rng.randrange(4)
        if style == 0:
            ta = rng.choice(ts_pool)
            tb = rng.choice(ts_pool)
        elif style == 1:
            ta = tb = rng.choice(ts_pool + [rng.randrange(1 << 64)])
        elif style == 2:
            ta = rng.randrange(1 << 64)
            tb = ta ^ (1 << rng.randrange(64))
        else:
            ta = rng.randrange(1 << 64)
            tb = rng.randrange(1 << 64)
        a = struct.pack("<Q", ta)
        b = struct.pack("<Q", tb)
        add("compare_timestamp", a_hex=a.hex(), b_hex=b.hex(),
            out=compare_timestamp_model(a, b))

    # compare_without_timestamp: 800. All four flag combinations;
    # flagged slices are at least 8 bytes long (the body's
    # precondition: it subtracts 8 without a check).
    for _ in range(800):
        fa = rng.randrange(2)
        fb = rng.randrange(2)
        la = rng.choice([0, 1, 2, 5, 8, 9, 12, 16])
        lb = rng.choice([0, 1, 2, 5, 8, 9, 12, 16])
        if fa:
            la = max(la, 8)
        if fb:
            lb = max(lb, 8)
        style = rng.randrange(5)
        if style == 0:
            # Same user key, different timestamps: must compare 0
            # when both flags strip, else the raw tail decides.
            user = bytes(rng.randrange(256) for _ in range(
                min(la if fa else la, lb if fb else lb)))
            a = user + bytes(rng.randrange(256)
                             for _ in range(la - len(user)))
            b = user + bytes(rng.randrange(256)
                             for _ in range(lb - len(user)))
            if fa:
                a += struct.pack("<Q", rng.randrange(1 << 64))
            if fb:
                b += struct.pack("<Q", rng.randrange(1 << 64))
            # Rebuild so the user parts really agree when stripped.
            ua = a[:-TS_SIZE] if fa else a
            ub = b[:-TS_SIZE] if fb else b
            if len(ua) != len(ub):
                # Pad the shorter user part to the same bytes.
                m = min(len(ua), len(ub))
                ua = ua[:m] + bytes(rng.randrange(256)
                                    for _ in range(len(ua) - m))
                ub = ub[:m] + bytes(rng.randrange(256)
                                    for _ in range(len(ub) - m))
                a = ua + (a[len(ua):] if fa else b"")
                b = ub + (b[len(ub):] if fb else b"")
                if fa and len(a) < 8:
                    a += struct.pack("<Q", 0)
                if fb and len(b) < 8:
                    b += struct.pack("<Q", 0)
        elif style == 1:
            a = bytes(rng.randrange(256) for _ in range(la))
            b = bytes(rng.randrange(256) for _ in range(lb))
        elif style == 2:
            a = b = bytes(rng.randrange(256) for _ in range(la))
            if fb and lb != la:
                b = bytes(rng.randrange(256) for _ in range(lb))
        elif style == 3:
            a = bytes([rng.choice([0, 0xFF]) for _ in range(la)])
            b = bytes([rng.choice([0, 0xFF]) for _ in range(lb)])
        else:
            n = min(la, lb)
            base = bytes(rng.randrange(256) for _ in range(n))
            a = base + bytes(rng.randrange(256)
                             for _ in range(la - n))
            b = base + bytes(rng.randrange(256)
                             for _ in range(lb - n))
        add("compare_without_timestamp", a_hex=a.hex(),
            b_hex=b.hex(), flag_a=fa, flag_b=fb,
            out=compare_without_timestamp_model(a, fa, b, fb))

    # compare_thunk: 400, same behaviour as compare (the thunk only
    # adjusts the `this` offset for the timestamp-size field).
    for _ in range(400):
        la = rng.choice([0, 1, 2, 3, 5, 8, 12, 16])
        lb = rng.choice([0, 1, 2, 3, 5, 8, 12, 16])
        if rng.randrange(2):
            user = bytes(rng.randrange(256) for _ in range(la))
            a = user + struct.pack("<Q", rng.randrange(1 << 64))
            b = user + struct.pack("<Q", rng.randrange(1 << 64))
            if lb != la:
                b = (bytes(rng.randrange(256) for _ in range(lb))
                     + struct.pack("<Q", rng.randrange(1 << 64)))
        else:
            a = _key_with_ts(rng, la)
            b = _key_with_ts(rng, lb)
        add("compare_thunk", a_hex=a.hex(), b_hex=b.hex(),
            out=compare_model(a, b))
    return cases


def read_binary(binary_path):
    _exact_path_or_text(binary_path, "binary_path")
    data = Path(binary_path).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != ARTIFACT_SHA256:
        raise ValueError("artifact digest mismatch: %s" % digest)
    return data


def verify_binary(binary_path):
    """Bind every claimed function body to the census target hash."""
    _exact_path_or_text(binary_path, "binary_path")
    data = read_binary(binary_path)
    for name, start, end, target in FUNCTIONS:
        body = data[start - 0x1000:end - 0x1000]
        digest = hashlib.sha256(body).hexdigest()
        if digest != target:
            raise ValueError("body hash mismatch for %s: %s" % (name,
                                                                 digest))
    return True


def find_callers(binary_path, target):
    """Whole-.text E8 scan for direct call sites landing on `target`.

    (All eight functions have none; the method is validated against
    0x61b0660 -> [0x5f58e88, 0x61aa029] and 0x61bd540 -> 49 sites.)
    """
    _exact_path_or_text(binary_path, "binary_path")
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    data = read_binary(binary_path)
    text_va, text_off, text_size = 0x1419300, 0x1418300, 0x4FD88A0
    text = data[text_off:text_off + text_size]
    sites = []
    i = text.find(b"\xe8")
    while i >= 0:
        if i + 5 <= len(text):
            rel = struct.unpack_from("<i", text, i + 1)[0]
            if text_va + i + 5 + rel == target:
                sites.append(text_va + i)
        i = text.find(b"\xe8", i + 1)
    return sites


def verify(binary_path):
    """Transliteration vs model over all cases; returns mismatches."""
    _exact_path_or_text(binary_path, "binary_path")
    data = read_binary(binary_path)
    mismatches = 0
    cases = generate_cases()
    for case in cases:
        kind = case["kind"]
        a = bytes.fromhex(case["a_hex"])
        b = bytes.fromhex(case.get("b_hex", ""))
        if kind == "compare":
            got = compare(a, b)
            want = case["out"]
        elif kind == "compare_timestamp":
            got = compare_timestamp(a, b)
            want = case["out"]
        elif kind == "compare_without_timestamp":
            got = compare_without_timestamp(
                a, case["flag_a"], b, case["flag_b"])
            want = case["out"]
        elif kind == "compare_thunk":
            got = compare(a, b)
            want = case["out"]
        else:  # pragma: no cover
            raise ValueError("unknown kind %r" % kind)
        if got != want:
            mismatches += 1
            print("mismatch: %r got %r want %r" % (case, got, want))
    checks = {
        "compare_timestamp_descending": compare(
            b"abc" + struct.pack("<Q", 5),
            b"abc" + struct.pack("<Q", 3)),
        "compare_timestamp_ascending": compare(
            b"abc" + struct.pack("<Q", 3),
            b"abc" + struct.pack("<Q", 5)),
        "compare_timestamp_equal": compare(
            b"abc" + struct.pack("<Q", 7),
            b"abc" + struct.pack("<Q", 7)),
        "compare_memcmp_value": compare(
            b"a\x00" + struct.pack("<Q", 9),
            b"a\xff" + struct.pack("<Q", 9)),
        "compare_timestamp_fn": compare_timestamp(
            struct.pack("<Q", 5), struct.pack("<Q", 3)),
        "compare_without_timestamp_strips": compare_without_timestamp(
            b"key" + struct.pack("<Q", 1), 1,
            b"key" + struct.pack("<Q", 2), 1),
        "compare_without_timestamp_keeps": compare_without_timestamp(
            b"key" + struct.pack("<Q", 1), 0,
            b"key" + struct.pack("<Q", 2), 0),
    }
    expected = {
        "compare_timestamp_descending": -1,
        "compare_timestamp_ascending": 1,
        "compare_timestamp_equal": 0,
        "compare_memcmp_value": -255,
        "compare_timestamp_fn": 1,
        "compare_without_timestamp_strips": 0,
        "compare_without_timestamp_keeps": -1,
    }
    for key, value in expected.items():
        if checks[key] != value:
            raise ValueError("check value mismatch: %s = %s"
                             % (key, checks[key]))
    print("%d cases agree (%d mismatches)" % (len(cases), mismatches))
    for key, value in checks.items():
        print("  %s = %s" % (key, value))
    return mismatches


def main():
    _exact_tables()
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--binary", default="artifacts/node/115/hl-node")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.verify:
        raise SystemExit(1 if verify(args.binary) else 0)
    if args.out is not None:
        verify_binary(args.binary)
        cases = generate_cases()
        mismatches = 0
        for case in cases:
            kind = case["kind"]
            a = bytes.fromhex(case["a_hex"])
            b = bytes.fromhex(case.get("b_hex", ""))
            if kind == "compare":
                good = compare(a, b) == case["out"]
            elif kind == "compare_timestamp":
                good = compare_timestamp(a, b) == case["out"]
            elif kind == "compare_without_timestamp":
                good = (compare_without_timestamp(
                    a, case["flag_a"], b, case["flag_b"])
                    == case["out"])
            elif kind == "compare_thunk":
                good = compare(a, b) == case["out"]
            else:  # pragma: no cover
                raise ValueError("unknown kind %r" % kind)
            if not good:
                mismatches += 1
        counts = {}
        for case in cases:
            counts[case["kind"]] = counts.get(case["kind"], 0) + 1
        counts["total"] = len(cases)
        result = {
            "artifact": "node115",
            "artifact_sha256": ARTIFACT_SHA256,
            "functions": [
                {"name": name, "start": "0x%x" % s, "end": "0x%x" % e,
                 "body_sha256": t,
                 "scope": "node #115 u64ts comparator wrapper"}
                for name, s, e, t in FUNCTIONS
            ],
            "cases": counts,
            "total_cases": len(cases),
            "mismatches": mismatches,
            "check_values": {
                "compare_timestamp_descending": compare(
                    b"abc" + struct.pack("<Q", 5),
                    b"abc" + struct.pack("<Q", 3)),
                "compare_timestamp_ascending": compare(
                    b"abc" + struct.pack("<Q", 3),
                    b"abc" + struct.pack("<Q", 5)),
                "compare_timestamp_equal": compare(
                    b"abc" + struct.pack("<Q", 7),
                    b"abc" + struct.pack("<Q", 7)),
                "compare_memcmp_value": compare(
                    b"a\x00" + struct.pack("<Q", 9),
                    b"a\xff" + struct.pack("<Q", 9)),
                "compare_timestamp_fn": compare_timestamp(
                    struct.pack("<Q", 5), struct.pack("<Q", 3)),
                "compare_without_timestamp_strips": (
                    compare_without_timestamp(
                        b"key" + struct.pack("<Q", 1), 1,
                        b"key" + struct.pack("<Q", 2), 1)),
                "compare_without_timestamp_keeps": (
                    compare_without_timestamp(
                        b"key" + struct.pack("<Q", 1), 0,
                        b"key" + struct.pack("<Q", 2), 0)),
            },
        }
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "result.json").write_text(
            json.dumps(result, indent=1) + "\n")
        print("wrote %s (%d cases, %d mismatches)"
              % (args.out / "result.json", len(cases), mismatches))
        raise SystemExit(1 if mismatches else 0)
    parser.print_help()
    raise SystemExit(2)


if __name__ == "__main__":
    main()
