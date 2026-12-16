#!/usr/bin/env python3
"""Static verifier for RE-009-node115-db-crate-map.

Authenticates node #115 (artifacts/node/115/hl-node), maps all 5 observed
`db/src/*.rs` diagnostic source paths (`block_reader.rs`, `db_home.rs`,
`db_hub.rs`, `owned_db_home.rs`, `rocks_db.rs`), verifies all 28 `Location`
records, their 18 enclosing FDE extents, and key instruction/constant anchors
for `owned_db_home`, `db_home`, `db_hub`, `rocks_db`, and `block_reader`.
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

DB_FILES = [
    "db/src/block_reader.rs",
    "db/src/db_home.rs",
    "db/src/db_hub.rs",
    "db/src/owned_db_home.rs",
    "db/src/rocks_db.rs",
]

# All 28 Location records across the 5 db/src/*.rs files.
EXPECTED_LOCATIONS = [
    ("db/src/block_reader.rs", 27, 70, 0x6445180),
    ("db/src/block_reader.rs", 29, 26, 0x644AB80),
    ("db/src/block_reader.rs", 45, 114, 0x6445168),
    ("db/src/db_home.rs", 21, 24, 0x6432DB8),
    ("db/src/db_home.rs", 21, 24, 0x648B948),
    ("db/src/db_home.rs", 21, 24, 0x64B7E78),
    ("db/src/db_home.rs", 85, 13, 0x648B960),
    ("db/src/db_home.rs", 85, 13, 0x64B7E90),
    ("db/src/db_home.rs", 286, 44, 0x648B868),
    ("db/src/db_home.rs", 291, 13, 0x648B8A8),
    ("db/src/db_home.rs", 291, 88, 0x648B8C0),
    ("db/src/db_home.rs", 302, 21, 0x648B8D8),
    ("db/src/db_home.rs", 302, 106, 0x648B8F0),
    ("db/src/db_home.rs", 309, 29, 0x648B908),
    ("db/src/db_home.rs", 310, 34, 0x648B920),
    ("db/src/db_home.rs", 317, 27, 0x648B890),
    ("db/src/db_hub.rs", 25, 38, 0x646E338),
    ("db/src/db_hub.rs", 25, 38, 0x649D948),
    ("db/src/db_hub.rs", 51, 18, 0x646E350),
    ("db/src/db_hub.rs", 51, 18, 0x649D960),
    ("db/src/db_hub.rs", 62, 41, 0x64089C8),
    ("db/src/db_hub.rs", 66, 14, 0x64089E0),
    ("db/src/db_hub.rs", 68, 14, 0x64089F8),
    ("db/src/owned_db_home.rs", 21, 9, 0x6408BD0),
    ("db/src/owned_db_home.rs", 72, 37, 0x646E320),
    ("db/src/owned_db_home.rs", 72, 37, 0x64B0A78),
    ("db/src/rocks_db.rs", 58, 49, 0x648F260),
    ("db/src/rocks_db.rs", 58, 49, 0x64B0A90),
]

EXPECTED_FDES = [
    ("block_reader_l27", 0x2A191E0, 0x2A195A7),
    ("block_reader_l29", 0x2B2BE60, 0x2B2C4F1),
    ("block_reader_l45", 0x2A0ACC0, 0x2A0B327),
    ("db_home_discovery_1", 0x25D3F20, 0x25D4CAB),
    ("db_home_discovery_2", 0x4468E30, 0x44699C0),
    ("db_home_discovery_3", 0x59FFA30, 0x5A007BB),
    ("db_home_validate_live", 0x44699C0, 0x4469BD8),
    ("db_home_validate_slow", 0x5A007C0, 0x5A00AF9),
    ("db_home_lifecycle", 0x44681E0, 0x4468B62),
    ("db_hub_init_live", 0x38B3AD0, 0x38B3F8C),
    ("db_hub_init_slow", 0x4E33EF0, 0x4E342A5),
    ("db_hub_lookup_live_1", 0x3D4C7C0, 0x3D4CBE0),
    ("db_hub_lookup_live_2", 0x3D4CBE0, 0x3D4D000),
    ("db_hub_lookup_live_3", 0x3D4D000, 0x3D4D420),
    ("db_hub_lookup_slow_1", 0x57C58D0, 0x57C5CF0),
    ("db_hub_lookup_slow_2", 0x57C5CF0, 0x57C6110),
    ("db_hub_lookup_slow_3", 0x57C6110, 0x57C6530),
    ("db_hub_l62_68", 0x1692CA0, 0x1692FE9),
    ("owned_db_home_validate", 0x16961B0, 0x1696729),
    ("owned_db_open_live", 0x4524660, 0x4524ADB),
    ("owned_db_open_slow", 0x57C6530, 0x57C70B4),
]

EXPECTED_ANCHORS = [
    # owned_db_home.rs:21: rejects paths containing "checkpoint" (10 bytes: "checkpoi" + "nt")
    (0x16961CC, "4983ff0a", "owned_db_home_validate", "compare path len against 10 ('checkpoint')"),
    (0x16961DC, "48b8636865636b706f69", "owned_db_home_validate", "load 8-byte ASCII literal 'checkpoi'"),
    (0x16961FA, "4881f76e740000", "owned_db_home_validate", "compare 2-byte ASCII literal 'nt'"),
    (0x169621D, "48b8636865636b706f69", "owned_db_home_validate", "exact-length-10 'checkpoi' check"),
    (0x169622F, "4881f16e740000", "owned_db_home_validate", "exact-length-10 'nt' check"),
    # owned_db_home.rs:72 & rocks_db.rs:58: live & slow open options
    (0x45247F2, "be00400000", "owned_db_open_live", "BLOCK_SIZE = 0x4000 (16 KiB)"),
    (0x452482E, "be00000008", "owned_db_open_live", "COMPANION_BYTES = 0x0800_0000 (128 MiB)"),
    (0x57C661B, "bf00400000", "owned_db_open_slow", "slow BLOCK_SIZE = 0x4000 (16 KiB)"),
    (0x57C671B, "be00000008", "owned_db_open_slow", "slow COMPANION_BYTES = 0x0800_0000 (128 MiB)"),
    (0x57C6872, "49bc0000000000000080", "owned_db_open_slow", "ERROR_NICHE = 0x8000_0000_0000_0000"),
    # db_home.rs:85: checks EvmState / db_bundle path guard
    (0x4469A72, "488d35dffffefb", "db_home_validate_live", "reference 'EvmState' literal in .rodata"),
    (0x4469B5D, "488d3d9140fefb", "db_home_validate_live", "reference 'db_home contains db_bundle in path: '"),
]

EXPECTED_RODATA_LITERALS = [
    (0x459A58, "EvmState"),
    (0x44DBF6, "db_home contains db_bundle in path: "),
    (0x47B3E2, "OwnedDbDirError"),
]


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
    _exact_list(DB_FILES, "db files")
    _exact_pinned(DB_FILES, "db files")
    _exact_list(EXPECTED_ANCHORS, "expected anchors")
    _exact_pinned(EXPECTED_ANCHORS, "expected anchors")
    _exact_list(EXPECTED_FDES, "expected fdes")
    _exact_pinned(EXPECTED_FDES, "expected fdes")
    _exact_list(EXPECTED_LOCATIONS, "expected locations")
    _exact_pinned(EXPECTED_LOCATIONS, "expected locations")
    _exact_list(EXPECTED_RODATA_LITERALS, "expected rodata literals")
    _exact_pinned(EXPECTED_RODATA_LITERALS, "expected rodata literals")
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
    return data, sections, by_name, bounds, relocs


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
        "source_files": DB_FILES,
        "locations": [
            {"file": f, "line": ln, "col": col, "slot": f"0x{slot:x}"}
            for f, ln, col, slot in EXPECTED_LOCATIONS
        ],
        "fdes": [
            {"name": n, "start": f"0x{s:x}", "end": f"0x{e:x}"}
            for n, s, e in EXPECTED_FDES
        ],
        "anchors": [
            {"va": f"0x{va:x}", "bytes": hx, "fde": fde, "role": role}
            for va, hx, fde, role in EXPECTED_ANCHORS
        ],
        "rodata_literals": [
            {"va": f"0x{va:x}", "text": txt}
            for va, txt in EXPECTED_RODATA_LITERALS
        ],
    }


def verify_record_dict(data: bytes, sections: list, by_name: dict, bounds: set, relocs: dict, record: dict) -> dict:
    _exact_image_data(data, "data")
    if type(sections) not in (list, tuple):
        raise ValueError("sections must be an exact list or tuple")
    _exact_dict(by_name, "by_name")
    if type(bounds) is not set:
        raise ValueError("bounds must be an exact set")
    _exact_dict(relocs, "relocs")
    _exact_dict(record, "record")
    # 1. All 28 Location records across all 5 db/src/*.rs files
    seen_files = set()
    for loc in record["locations"]:
        slot = int(loc["slot"], 16)
        expected_file = loc["file"].encode("utf-8")
        str_va = relocs.get(slot)
        if str_va is None:
            raise ValueError(f"Location slot 0x{slot:x} missing R_X86_64_RELATIVE relocation")
        flen, line, col = struct.unpack("<QII", read_va(data, sections, slot + 8, 16))
        actual_file = read_va(data, sections, str_va, flen)
        if actual_file != expected_file or line != loc["line"] or col != loc["col"]:
            raise ValueError(
                f"Location 0x{slot:x} mismatch: {actual_file!r}:{line}:{col} != {expected_file!r}:{loc['line']}:{loc['col']}"
            )
        seen_files.add(loc["file"])
    if sorted(seen_files) != sorted(record["source_files"]):
        raise ValueError(f"db source file coverage mismatch: {sorted(seen_files)}")

    # 2. All 21 FDE extents
    fde_map = {}
    for fde in record["fdes"]:
        s, e = int(fde["start"], 16), int(fde["end"], 16)
        if (s, e) not in bounds:
            raise ValueError(f"FDE {fde['name']} 0x{s:x}..0x{e:x} not in indexed .eh_frame")
        fde_map[fde["name"]] = (s, e)

    # 3. All instruction anchors
    for anc in record["anchors"]:
        va = int(anc["va"], 16)
        expected = bytes.fromhex(anc["bytes"])
        s, e = fde_map[anc["fde"]]
        if not (s <= va < va + len(expected) <= e):
            raise ValueError(f"anchor 0x{va:x} outside FDE {anc['fde']}")
        actual = read_va(data, sections, va, len(expected))
        if actual != expected:
            raise ValueError(f"anchor 0x{va:x} bytes mismatch: {actual.hex()} != {expected.hex()}")

    # 4. Rodata string literals
    for lit in record["rodata_literals"]:
        va = int(lit["va"], 16)
        exp = lit["text"].encode("utf-8")
        act = read_va(data, sections, va, len(exp))
        if act != exp:
            raise ValueError(f"rodata literal 0x{va:x} mismatch: {act!r} != {exp!r}")

    return {
        "source_files": len(seen_files),
        "locations": len(record["locations"]),
        "fdes": len(fde_map),
        "anchors": len(record["anchors"]),
        "literals": len(record["rodata_literals"]),
    }


def run_negative_controls(data, sections, by_name, bounds, relocs, record) -> int:
    _exact_image_data(data, "data")
    if type(sections) is bool or type(sections) is float or (isinstance(sections, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(sections) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("sections must be exact")
    _exact_dict(by_name, "by_name")
    if type(bounds) is not set:
        raise ValueError("bounds must be an exact set")
    _exact_dict(relocs, "relocs")
    _exact_dict(record, "record")
    def clone():
        return json.loads(json.dumps(record))

    controls = []
    # 1. Wrong Location line number
    c1 = clone()
    c1["locations"][0]["line"] += 1
    controls.append(("bad_location_line", c1))
    # 2. Corrupted "checkpoint" ASCII immediate in owned_db_home
    c2 = clone()
    c2["anchors"][1]["bytes"] = "48b8636865636b706f68"
    controls.append(("bad_checkpoint_literal", c2))
    # 3. Corrupted BLOCK_SIZE immediate
    c3 = clone()
    c3["anchors"][5]["bytes"] = "be00200000"
    controls.append(("bad_block_size", c3))
    # 4. Corrupted ERROR_NICHE immediate
    c4 = clone()
    c4["anchors"][9]["bytes"] = "49bc0100000000000080"
    controls.append(("bad_error_niche", c4))
    # 5. Corrupted FDE end
    c5 = clone()
    c5["fdes"][0]["end"] = "0x2a195a0"
    controls.append(("bad_fde_end", c5))
    # 6. Corrupted rodata literal
    c6 = clone()
    c6["rodata_literals"][0]["text"] = "EvmStatX"
    controls.append(("bad_rodata_literal", c6))

    for name, mutated in controls:
        try:
            verify_record_dict(data, sections, by_name, bounds, relocs, mutated)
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

    data, sections, by_name, bounds, relocs = load_elf(args.target)
    record = build_records() if args.write or not RECORDS_PATH.is_file() else json.loads(RECORDS_PATH.read_text())
    stats = verify_record_dict(data, sections, by_name, bounds, relocs, record)
    if args.write:
        RECORDS_PATH.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    rejected = run_negative_controls(data, sections, by_name, bounds, relocs, record)
    print(
        f"RE-009-node115-db-crate-map verified: "
        f"{stats['source_files']}/5 db files, {stats['locations']} Locations, "
        f"{stats['fdes']} FDEs, {stats['anchors']} anchors, {stats['literals']} literals, "
        f"{rejected}/{rejected} negative controls rejected."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
