#!/usr/bin/env python3
"""Static verifier for RE-009-node115-abci-blake3-root.

Proves that node #115's state-root digest path
(`0x548dad0 -> slot 0x64e7820 -> 0x41c5140 -> 0x160bee0 / 0x160b3a0 / 0x160bcd0`)
is exact standard unkeyed BLAKE3:
- Standard 8-word BLAKE3 IV at .rodata 0x457ae0..0x457b00
- 1024-byte chunking (0x400) and CHUNK_END (0x02) in 0x160b3a0
- ROOT (0x08) flag and 5-arm platform finalize jump table at 0x46ab4c in 0x160bcd0
- All 4 SIMD/portable compress targets via .rela.dyn slots
  (0x160d200 portable, 0x633d0c0 SSE2, 0x633fac0 SSE4.1/AVX2, 0x6345bc0 AVX-512)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
RECORDS_PATH = PACKET_DIR / "records.json"

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105896032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

BLAKE3_IV_VA = 0x457AE0
BLAKE3_IV = [
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
]

EXPECTED_FDES = [
    ("abci_hash_slow_2", 0x548DAD0, 0x548DCD3),
    ("outer_root_digest", 0x41C5140, 0x41C540A),
    ("blake3_platform_detect", 0x160BEE0, 0x160BF68),
    ("blake3_hasher_update", 0x160B3A0, 0x160BCCE),
    ("blake3_hasher_finalize", 0x160BCD0, 0x160BDA0),
]

EXPECTED_ANCHORS = [
    (0x548DB1A, "ff15009d0501", "abci_hash_slow_2", "call outer_root_digest via slot 0x64e7820"),
    (0x41C52D8, "ff15aaa13102", "outer_root_digest", "call Platform::detect (0x160bee0) via slot 0x64df488"),
    (0x41C52F5, "0f100de42729fc", "outer_root_digest", "load BLAKE3 IV[0..4] from .rodata 0x457ae0"),
    (0x41C5301, "0f1015e82729fc", "outer_root_digest", "load BLAKE3 IV[4..8] from .rodata 0x457af0"),
    (0x41C5367, "888424fb000000", "outer_root_digest", "store platform selector byte at context+0x6b"),
    (0x41C5387, "ff1583a13102", "outer_root_digest", "call Hasher::update (0x160b3a0) via slot 0x64df510"),
    (0x41C539A, "ff1578a13102", "outer_root_digest", "call Hasher::finalize (0x160bcd0) via slot 0x64df518"),
    (0x160B3DC, "41bf00040000", "blake3_hasher_update", "1024-byte (0x400) BLAKE3 chunk length"),
    (0x160B412, "0c02", "blake3_hasher_update", "OR domain flag CHUNK_END (0x02)"),
    (0x160BD08, "0c08", "blake3_hasher_finalize", "OR domain flag ROOT (0x08)"),
    (0x160BD12, "488d3533eee5fe", "blake3_hasher_finalize", "load 5-arm platform finalize jump table 0x46ab4c"),
    (0x160BD33, "ff15175ced04", "blake3_hasher_finalize", "call compress_in_place SSE4.1/AVX2 via slot 0x64e1950"),
    (0x160BD4C, "ff15065ced04", "blake3_hasher_finalize", "call compress_in_place AVX-512 via slot 0x64e1958"),
    (0x160BD65, "ff15f55bed04", "blake3_hasher_finalize", "call compress_in_place portable via slot 0x64e1960"),
    (0x160BD7E, "ff15e45bed04", "blake3_hasher_finalize", "call compress_in_place SSE2 via slot 0x64e1968"),
]

EXPECTED_SLOTS = [
    ("outer_root_digest", 0x64E7820, 0x41C5140),
    ("blake3_platform_detect", 0x64DF488, 0x160BEE0),
    ("blake3_hasher_update", 0x64DF510, 0x160B3A0),
    ("blake3_hasher_finalize", 0x64DF518, 0x160BCD0),
    ("compress_portable", 0x64E1960, 0x160D200),
    ("compress_sse2", 0x64E1968, 0x633D0C0),
    ("compress_sse41_avx2", 0x64E1950, 0x633FAC0),
    ("compress_avx512", 0x64E1958, 0x6345BC0),
]

FINALIZE_JT_BASE = 0x46AB4C
FINALIZE_JT_TARGETS = [0x160BD54, 0x160BD6D, 0x160BD22, 0x160BD22, 0x160BD3B]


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
    _exact_list(BLAKE3_IV, "blake3 iv")
    _exact_pinned(BLAKE3_IV, "blake3 iv")
    _exact_int(BLAKE3_IV_VA, "blake3 iv va", 1 << 512, -(1 << 512))
    _exact_list(EXPECTED_ANCHORS, "expected anchors")
    _exact_pinned(EXPECTED_ANCHORS, "expected anchors")
    _exact_list(EXPECTED_FDES, "expected fdes")
    _exact_pinned(EXPECTED_FDES, "expected fdes")
    _exact_list(EXPECTED_SLOTS, "expected slots")
    _exact_pinned(EXPECTED_SLOTS, "expected slots")
    _exact_int(FINALIZE_JT_BASE, "finalize jt base", 1 << 512, -(1 << 512))
    _exact_list(FINALIZE_JT_TARGETS, "finalize jt targets")
    _exact_pinned(FINALIZE_JT_TARGETS, "finalize jt targets")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(ROOT, "root")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def load_elf(target_path: Path):
    _exact_path(target_path, "target_path")
    data = target_path.read_bytes()
    if len(data) != TARGET_SIZE:
        raise ValueError(f"size mismatch {len(data)} != {TARGET_SIZE}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARGET_SHA256:
        raise ValueError(f"sha256 mismatch {digest}")
    sections, header = unwind_index(data)
    _, fdes = eh_frame_records(data, sections)
    indexed = {(r["start"], r["fde"]) for r in header}
    bounds = {(r["start"], r["end"]) for r in fdes if (r["start"], r["fde"]) in indexed}
    by_name = {s["name"]: s for s in sections}
    rela = by_name[".rela.dyn"]
    relocs = {
        slot: addend
        for slot, info, addend in struct.iter_unpack(
            "<QQq", data[rela["offset"] : rela["offset"] + rela["size"]]
        )
        if (info & 0xFFFFFFFF) == 8
    }
    return data, sections, bounds, relocs


def read_va(data: bytes, sections: list, va: int, size: int) -> bytes:
    _exact_image_data(data, "data")
    if type(sections) not in (list, tuple):
        raise ValueError("sections must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    sec = next((s for s in sections if s["address"] <= va and va + size <= s["address"] + s["size"]), None)
    if sec is None or sec["offset"] == 0:
        raise ValueError(f"VA 0x{va:x}..0x{va+size:x} not file-backed")
    off = sec["offset"] + (va - sec["address"])
    return data[off : off + size]


def build_records() -> dict:
    return {
        "target": {"path": TARGET_REL, "size": TARGET_SIZE, "sha256": TARGET_SHA256},
        "blake3_iv": {"va": f"0x{BLAKE3_IV_VA:x}", "words": [f"0x{w:08x}" for w in BLAKE3_IV]},
        "fdes": [{"name": n, "start": f"0x{s:x}", "end": f"0x{e:x}"} for n, s, e in EXPECTED_FDES],
        "anchors": [
            {"va": f"0x{va:x}", "bytes": hx, "fde": fde, "role": role}
            for va, hx, fde, role in EXPECTED_ANCHORS
        ],
        "relocation_slots": [
            {"name": n, "slot": f"0x{slot:x}", "target": f"0x{t:x}"}
            for n, slot, t in EXPECTED_SLOTS
        ],
        "finalize_jump_table": {
            "base": f"0x{FINALIZE_JT_BASE:x}",
            "arms": [f"0x{t:x}" for t in FINALIZE_JT_TARGETS],
        },
    }


def verify_record_dict(data: bytes, sections: list, bounds: set, relocs: dict, record: dict) -> dict:
    _exact_image_data(data, "data")
    if type(sections) not in (list, tuple):
        raise ValueError("sections must be an exact list or tuple")
    if type(bounds) is not set:
        raise ValueError("bounds must be an exact set")
    _exact_dict(relocs, "relocs")
    _exact_dict(record, "record")
    iv_va = int(record["blake3_iv"]["va"], 16)
    actual_iv = list(struct.unpack("<8I", read_va(data, sections, iv_va, 32)))
    expected_iv = [int(w, 16) for w in record["blake3_iv"]["words"]]
    if actual_iv != expected_iv:
        raise ValueError(f"BLAKE3 IV mismatch at 0x{iv_va:x}")

    fde_map = {}
    for fde in record["fdes"]:
        s, e = int(fde["start"], 16), int(fde["end"], 16)
        if (s, e) not in bounds:
            raise ValueError(f"FDE {fde['name']} 0x{s:x}..0x{e:x} not in indexed .eh_frame")
        fde_map[fde["name"]] = (s, e)

    for anc in record["anchors"]:
        va = int(anc["va"], 16)
        exp = bytes.fromhex(anc["bytes"])
        s, e = fde_map[anc["fde"]]
        if not (s <= va < va + len(exp) <= e):
            raise ValueError(f"anchor 0x{va:x} outside FDE {anc['fde']}")
        act = read_va(data, sections, va, len(exp))
        if act != exp:
            raise ValueError(f"anchor 0x{va:x} mismatch: {act.hex()} != {exp.hex()}")

    for sl in record["relocation_slots"]:
        slot = int(sl["slot"], 16)
        target = int(sl["target"], 16)
        if relocs.get(slot) != target:
            raise ValueError(f"slot 0x{slot:x} target 0x{relocs.get(slot, 0):x} != 0x{target:x}")

    jt = record["finalize_jump_table"]
    jbase = int(jt["base"], 16)
    for i, arm_hex in enumerate(jt["arms"]):
        rel = struct.unpack("<i", read_va(data, sections, jbase + i * 4, 4))[0]
        if jbase + rel != int(arm_hex, 16):
            raise ValueError(f"finalize jump table arm {i} -> 0x{jbase+rel:x} != {arm_hex}")

    return {
        "fdes": len(fde_map),
        "anchors": len(record["anchors"]),
        "slots": len(record["relocation_slots"]),
        "jt_arms": len(jt["arms"]),
    }


def run_negative_controls(data, sections, bounds, relocs, record) -> int:
    _exact_image_data(data, "data")
    if type(sections) not in (list, dict):
        raise ValueError("sections must be an exact list or dict")
    if type(bounds) is not set:
        raise ValueError("bounds must be an exact set")
    _exact_dict(relocs, "relocs")
    _exact_dict(record, "record")
    def clone():
        return json.loads(json.dumps(record))

    controls = []
    c1 = clone()
    c1["blake3_iv"]["words"][0] = "0x6a09e668"
    controls.append(("corrupted_blake3_iv", c1))
    c2 = clone()
    c2["anchors"][7]["bytes"] = "41bf00020000"
    controls.append(("corrupted_chunk_len_1024", c2))
    c3 = clone()
    c3["anchors"][9]["bytes"] = "0c04"
    controls.append(("corrupted_root_flag_8", c3))
    c4 = clone()
    c4["relocation_slots"][4]["target"] = "0x160d204"
    controls.append(("corrupted_portable_compress_slot", c4))
    c5 = clone()
    c5["finalize_jump_table"]["arms"][4] = "0x160bd22"
    controls.append(("corrupted_avx512_jt_arm", c5))

    for name, mutated in controls:
        try:
            verify_record_dict(data, sections, bounds, relocs, mutated)
        except ValueError:
            continue
        raise AssertionError(f"negative control {name} passed")
    return len(controls)


def main() -> int:
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / TARGET_REL)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    data, sections, bounds, relocs = load_elf(args.target)
    record = build_records() if args.write or not RECORDS_PATH.is_file() else json.loads(RECORDS_PATH.read_text())
    stats = verify_record_dict(data, sections, bounds, relocs, record)
    if args.write:
        RECORDS_PATH.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    rejected = run_negative_controls(data, sections, bounds, relocs, record)
    print(
        f"RE-009-node115-abci-blake3-root verified: "
        f"8/8 BLAKE3 IV words, {stats['fdes']} FDEs, {stats['anchors']} anchors, "
        f"{stats['slots']} reloc slots, {stats['jt_arms']} finalize JT arms, "
        f"{rejected}/{rejected} negative controls rejected."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
