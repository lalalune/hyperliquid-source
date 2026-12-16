#!/usr/bin/env python3
"""Static verifier for RE-009-node115-exchange-root-capture-and-db-paths.

Verifies against node #115 (artifacts/node/115/hl-node):
1. All 74 contiguous `Exchange` state-root field capture offsets (`rsp+0x128..=0x370`)
   in BOTH live (`0x269a1b0..0x269ab6b`) and slow (`0x4e34ce0..0x4e3569b`) engines,
   proving exact 74/74 slot->offset layout parity between live and slow builds.
2. `db/src/db_home.rs:286..317` (`0x44681e0..0x4468b62`) checkpoint path formatting
   (`"/checkpoint"` at `.rodata 0x434739` and `"/lt_hashes.json"` at `.rodata 0x44f3c9`).
3. `0x51520f0..0x51528fb` timer maturity arithmetic (`0x515218d..0x51522cd`: `f64`
   delay seconds -> `Duration::from_secs_f64` slot `0x64e0f70 -> 0x15ed960`,
   `1_000_000_000` ns/s `0x3b9aca00`, `i64::MAX` clamp `0x7fffffffffffffff`,
   `NaiveDateTime::checked_add_signed` slot `0x64e0f78 -> 0x162a9a0`, `cmp [r15], edx; setge dl`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
RECORDS_PATH = PACKET_DIR / "records.json"

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105896032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

EXPECTED_FDES = [
    ("exchange_root_capture_live", 0x269A1B0, 0x269AB6B),
    ("exchange_root_capture_slow", 0x4E34CE0, 0x4E3569B),
    ("db_home_checkpoint_save", 0x44681E0, 0x4468B62),
    ("tracker_timer_callback", 0x51520F0, 0x51528FB),
]

# All 74 contiguous Exchange field offsets captured at rsp+0x128..=rsp+0x370 (step 8).
EXPECTED_74_OFFSETS = [
    0x0000, 0x07C0, 0x0080, 0x07D8, 0x0968, 0x0B9A, 0x0B98, 0x09F8,
    0x0670, 0x0B78, 0x0A78, 0x09B0, 0x0A18, 0x0B99, 0x0B90, 0x0A38,
    0x3AC0, 0x3AD8, 0x3AF0, 0x4158, 0x4168, 0x3C58, 0x41E8, 0x0BA0,
    0x3F08, 0x0D88, 0x4200, 0x4220, 0x10E8, 0x4178, 0x4288, 0x4294,
    0x4228, 0x3CE8, 0x3F88, 0x4188, 0x3FA8, 0x3FC8, 0x42AC, 0x4230,
    0x4238, 0x10F8, 0x4240, 0x3A00, 0x3A40, 0x3A80, 0x1108, 0x3D40,
    0x4198, 0x3FF8, 0x4018, 0x4038, 0x37E0, 0x42AD, 0x4058, 0x40A0,
    0x40C0, 0x41A8, 0x41D8, 0x4250, 0x42A0, 0x42AE, 0x4268, 0x37F0,
    0x4138, 0x42AF, 0x3830, 0x3D78, 0x3858, 0x42B0, 0x4270, 0x3D98,
    0x3E50, 0x3908,
]

EXPECTED_ANCHORS = [
    (0x44683A8, "488d358ac3fcfb", "db_home_checkpoint_save", "reference '/checkpoint' literal"),
    (0x446857F, "488d35436efefb", "db_home_checkpoint_save", "reference '/lt_hashes.json' literal (1)"),
    (0x44685D9, "488d35e96dfefb", "db_home_checkpoint_save", "reference '/lt_hashes.json' literal (2)"),
    (0x515218D, "f20f1000", "tracker_timer_callback", "load f64 delay seconds from [tracker+0x88]"),
    (0x51521AA, "ff15c0ed3801", "tracker_timer_callback", "call Duration::from_secs_f64 via slot 0x64e0f70"),
    (0x51521B2, "b900ca9a3b", "tracker_timer_callback", "load 1_000_000_000 ns/s (0x3b9aca00)"),
    (0x51521C6, "48b8ffffffffffffff7f", "tracker_timer_callback", "load i64::MAX clamp (0x7fffffffffffffff)"),
    (0x5152207, "ff156bed3801", "tracker_timer_callback", "call checked_add_signed via slot 0x64e0f78"),
    (0x51522CA, "413917", "tracker_timer_callback", "compare current_time >= inserted_time + delay"),
    (0x51522CD, "0f9dc2", "tracker_timer_callback", "setge dl (timer mature flag)"),
]

EXPECTED_SLOTS = [
    ("duration_from_secs_f64", 0x64E0F70, 0x15ED960),
    ("naive_datetime_checked_add_signed", 0x64E0F78, 0x162A9A0),
]

EXPECTED_LITERALS = [
    (0x43473B, "/checkpoint"),
    (0x44F3CB, "/lt_hashes.json"),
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
    _exact_list(EXPECTED_74_OFFSETS, "expected 74 offsets")
    _exact_pinned(EXPECTED_74_OFFSETS, "expected 74 offsets")
    _exact_list(EXPECTED_ANCHORS, "expected anchors")
    _exact_pinned(EXPECTED_ANCHORS, "expected anchors")
    _exact_list(EXPECTED_FDES, "expected fdes")
    _exact_pinned(EXPECTED_FDES, "expected fdes")
    _exact_list(EXPECTED_LITERALS, "expected literals")
    _exact_pinned(EXPECTED_LITERALS, "expected literals")
    _exact_list(EXPECTED_SLOTS, "expected slots")
    _exact_pinned(EXPECTED_SLOTS, "expected slots")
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


def extract_74_captures(data: bytes, sections: list, start: int, end: int) -> list[tuple[int, int]]:
    _exact_image_data(data, "data")
    if type(sections) not in (list, tuple):
        raise ValueError("sections must be an exact list or tuple")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.syntax = capstone.CS_OPT_SYNTAX_INTEL
    code = read_va(data, sections, start, end - start)
    last_lea = {}
    caps = {}
    for ins in md.disasm(code, start):
        if ins.mnemonic == "lea" and "[r15" in ins.op_str:
            reg = ins.op_str.split(",")[0].strip()
            off_s = ins.op_str.split("[r15")[1].split("]")[0].strip()
            off = 0 if not off_s else int(off_s.replace(" ", ""), 16)
            last_lea[reg] = off
        elif ins.mnemonic == "mov" and ins.op_str.startswith("qword ptr [rsp + "):
            slot = int(ins.op_str.split("[rsp + ")[1].split("]")[0], 16)
            src = ins.op_str.split(",")[1].strip()
            if 0x128 <= slot <= 0x370:
                if src == "r15":
                    caps[slot] = 0
                elif src in last_lea:
                    caps[slot] = last_lea[src]
    return sorted(caps.items())


def build_records() -> dict:
    return {
        "target": {"path": TARGET_REL, "size": TARGET_SIZE, "sha256": TARGET_SHA256},
        "fdes": [{"name": n, "start": f"0x{s:x}", "end": f"0x{e:x}"} for n, s, e in EXPECTED_FDES],
        "capture_slots": [
            {"index": i, "rsp_offset": f"0x{0x128 + i * 8:x}", "exchange_offset": f"0x{off:x}"}
            for i, off in enumerate(EXPECTED_74_OFFSETS)
        ],
        "anchors": [
            {"va": f"0x{va:x}", "bytes": hx, "fde": fde, "role": role}
            for va, hx, fde, role in EXPECTED_ANCHORS
        ],
        "relocation_slots": [
            {"name": n, "slot": f"0x{slot:x}", "target": f"0x{t:x}"}
            for n, slot, t in EXPECTED_SLOTS
        ],
        "rodata_literals": [{"va": f"0x{va:x}", "text": txt} for va, txt in EXPECTED_LITERALS],
    }


def verify_record_dict(data: bytes, sections: list, bounds: set, relocs: dict, record: dict) -> dict:
    _exact_image_data(data, "data")
    if type(sections) not in (list, dict):
        raise ValueError("sections must be an exact list or dict")
    if type(bounds) is not set:
        raise ValueError("bounds must be an exact set")
    _exact_dict(relocs, "relocs")
    _exact_dict(record, "record")
    fde_map = {}
    for fde in record["fdes"]:
        s, e = int(fde["start"], 16), int(fde["end"], 16)
        if (s, e) not in bounds:
            raise ValueError(f"FDE {fde['name']} 0x{s:x}..0x{e:x} not in indexed .eh_frame")
        fde_map[fde["name"]] = (s, e)

    expected_pairs = [
        (int(r["rsp_offset"], 16), int(r["exchange_offset"], 16))
        for r in record["capture_slots"]
    ]
    live_pairs = extract_74_captures(data, sections, *fde_map["exchange_root_capture_live"])
    slow_pairs = extract_74_captures(data, sections, *fde_map["exchange_root_capture_slow"])
    if live_pairs != expected_pairs:
        raise ValueError(f"live capture mismatch: {len(live_pairs)} vs {len(expected_pairs)}")
    if slow_pairs != expected_pairs:
        raise ValueError(f"slow capture mismatch: {len(slow_pairs)} vs {len(expected_pairs)}")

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
            raise ValueError(f"slot 0x{slot:x} target mismatch")

    for lit in record["rodata_literals"]:
        va = int(lit["va"], 16)
        exp = lit["text"].encode("utf-8")
        act = read_va(data, sections, va, len(exp))
        if act != exp:
            raise ValueError(f"rodata literal 0x{va:x} mismatch: {act!r} != {exp!r}")

    return {
        "fdes": len(fde_map),
        "capture_slots": len(expected_pairs),
        "anchors": len(record["anchors"]),
        "slots": len(record["relocation_slots"]),
        "literals": len(record["rodata_literals"]),
    }


def run_negative_controls(data, sections, bounds, relocs, record) -> int:
    _exact_image_data(data, "data")
    if type(sections) is bool or type(sections) is float or (isinstance(sections, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(sections) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("sections must be exact")
    if type(bounds) is not set:
        raise ValueError("bounds must be an exact set")
    _exact_dict(relocs, "relocs")
    _exact_dict(record, "record")
    def clone():
        return json.loads(json.dumps(record))

    controls = []
    # 1. Corrupt tracker +0x3e50 offset in slot 72
    c1 = clone()
    c1["capture_slots"][72]["exchange_offset"] = "0x3e58"
    controls.append(("corrupted_3e50_capture_slot", c1))
    # 2. Drop one capture slot (73 instead of 74)
    c2 = clone()
    c2["capture_slots"].pop()
    controls.append(("truncated_capture_table", c2))
    # 3. Corrupt "/lt_hashes.json" literal
    c3 = clone()
    c3["rodata_literals"][1]["text"] = "/lt_hashes.jsox"
    controls.append(("corrupted_lt_hashes_literal", c3))
    # 4. Corrupt ns/s constant 0x3b9aca00
    c4 = clone()
    c4["anchors"][5]["bytes"] = "b901ca9a3b"
    controls.append(("corrupted_ns_per_sec", c4))
    # 5. Invert setge -> setl in timer maturity check
    c5 = clone()
    c5["anchors"][9]["bytes"] = "0f9cc2"
    controls.append(("inverted_timer_setge", c5))
    # 6. Corrupt Duration::from_secs_f64 slot target
    c6 = clone()
    c6["relocation_slots"][0]["target"] = "0x15ed964"
    controls.append(("corrupted_duration_slot", c6))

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

    data, sections, _, bounds, relocs = load_elf(args.target)
    record = build_records() if args.write or not RECORDS_PATH.is_file() else json.loads(RECORDS_PATH.read_text())
    stats = verify_record_dict(data, sections, bounds, relocs, record)
    if args.write:
        RECORDS_PATH.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    rejected = run_negative_controls(data, sections, bounds, relocs, record)
    print(
        f"RE-009-node115-exchange-root-capture-and-db-paths verified: "
        f"{stats['capture_slots']}/74 live==slow Exchange capture offsets, "
        f"{stats['fdes']} FDEs, {stats['anchors']} anchors, {stats['slots']} reloc slots, "
        f"{stats['literals']} literals, {rejected}/{rejected} negative controls rejected."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
