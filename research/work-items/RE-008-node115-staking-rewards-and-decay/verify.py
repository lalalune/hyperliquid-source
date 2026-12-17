#!/usr/bin/env python3
"""Verify node #115 CStaking reward emission rate, periodic bucket guards, commission split, and 0.99 decay."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
RECORDS_PATH = PACKET_DIR / "records.json"

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032

FUNCTIONS = [
    ("reward_rate_per_step", 0x3C38360, 0x3C3854E),
    ("maybe_stage_distribute_and_decay", 0x3C3F780, 0x3C403F7),
    ("stage_reward", 0x422C320, 0x422C95F),
    ("stage_validator_reward_closure", 0x3D66500, 0x3D66A5D),
    ("distribute_staged_rewards", 0x422ABF0, 0x422C320),
    ("decay_staking", 0x422A630, 0x422ABE5),
]

RODATA_F64_ANCHORS = [
    ("seconds_per_year_365_25d", 0x459058, 31_557_600.0, "0x417e187e00000000"),
    ("ms_per_second", 0x459A60, 1_000.0, "0x408f400000000000"),
    ("emission_base_factor", 0x4596B0, 0.015, "0x3f8eb851eb851eb8"),
    ("emission_quadratic_coeff", 0x459420, -0.5, "0xbfe0000000000000"),
    ("commission_bps_scale", 0x459B50, 0.0001, "0x3f1a36e2eb1c432d"),
    ("reward_fraction_ceiling", 0x4590B8, 1.01, "0x3ff028f5c28f5c29"),
    ("staking_decay_factor", 0x459208, 0.99, "0x3fefae147ae147ae"),
    ("positive_infinity", 0x459010, float("inf"), "0x7ff0000000000000"),
]

RODATA_STR_ANCHORS = [
    ("c_staking_stage_reward", 0x7BBE59, "c_staking_stage_reward"),
    ("c_staking_distribute_staged_rewards", 0x7BBE6F, "c_staking_distribute_staged_rewards"),
    ("decay_staking", 0x7BBEE3, "decay_staking"),
]

# Key instruction windows inside the 6 FDEs (name, func, start_va, end_va, expected_bytes_hex)
WINDOWS = [
    ("reward_rate_sqrt_max_quadratic", "reward_rate_per_step", 0x3C3850D, 0x3C38539,
     "f20f51c0f20f1015971182fcf20f5fc2f20f5ed0660f28c2f20f59c2f20f5905ef0e82fcf20f58c2f20f5ec1"),
    ("periodic_stage_bucket_guard", "maybe_stage_distribute_and_decay", 0x3C3F8A5, 0x3C3F8BB,
     "498b8ec00200004839c87607498986c00200004839c8"),
    ("periodic_distribute_bucket_guard", "maybe_stage_distribute_and_decay", 0x3C3FA5B, 0x3C3FA71,
     "498b8ed00200004839c87607498986d00200004839c8"),
    ("periodic_decay_bucket_guard", "maybe_stage_distribute_and_decay", 0x3C402A7, 0x3C402BD,
     "498b8eb00200004839c87607498986b00200004839c8"),
    ("stage_reward_calls_rate", "stage_reward", 0x422C371, 0x422C376, "e8eabfa0ff"),
    ("stage_closure_reserve_cap", "stage_validator_reward_closure", 0x3D669E6, 0x3D66A16,
     "4c8b63084d89e54d29fd7312488d357f0a72024531ed31ffff15a4e477024c896b084d29ec498b1e4889d84c01e07228"),
    ("distribute_commission_bps_guard", "distribute_staged_rewards", 0x422B0D0, 0x422B0E6,
     "f20f590578ea22fcf20f100dd8df22fc660f2ec8731a"),
    ("distribute_delegator_share_guard", "distribute_staged_rewards", 0x422B747, 0x422B76B,
     "f20f5e842430020000660f57c9660f2ec17246f20f100d56d922fc660f2ec8b900000000"),
    ("decay_asymmetric_drop_and_099", "decay_staking", 0x422A7A0, 0x422A7D8,
     "488b02488b4a084889ce4829c672e166480f6ece660f620d546a22fc660f5c0dac5922fc660f28c1660f15c1f20f58c1f20f590530ea22fc"),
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
    _exact_path(BINARY_PATH, "binary path")
    _exact_str(EXPECTED_BINARY_SHA256, "expected binary sha256")
    _exact_int(EXPECTED_BINARY_SIZE, "expected binary size", 1 << 512, -(1 << 512))
    _exact_path(FDE_TSV, "fde tsv")
    _exact_list(FUNCTIONS, "functions")
    _exact_pinned(FUNCTIONS, "functions")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO_ROOT, "repo root")
    _exact_list(RODATA_F64_ANCHORS, "rodata f64 anchors")
    _exact_pinned(RODATA_F64_ANCHORS, "rodata f64 anchors", allow_float=True)
    _exact_list(RODATA_STR_ANCHORS, "rodata str anchors")
    _exact_pinned(RODATA_STR_ANCHORS, "rodata str anchors")
    _exact_list(WINDOWS, "windows")
    _exact_pinned(WINDOWS, "windows")

def parse_sections(blob: bytes) -> dict[str, tuple[int, int, int]]:
    _exact_image_data(blob, "blob")
    e_shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", blob, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", blob, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", blob, 0x3E)[0]
    shstr_off = struct.unpack_from("<Q", blob, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size, _sh_link, _sh_info = (
            struct.unpack_from("<IIQQQQII", blob, off)
        )
        end = blob.find(b"\0", shstr_off + sh_name)
        secs[blob[shstr_off + sh_name : end].decode("latin1")] = (sh_addr, sh_offset, sh_size)
    return secs


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                s = int(parts[0], 16) if parts[0].startswith("0x") else int(parts[0])
                e = int(parts[1], 16) if parts[1].startswith("0x") else int(parts[1])
                fdes[s] = e
    return fdes


def build_records(data: bytes) -> dict[str, object]:
    _exact_image_data(data, "data")
    secs = parse_sections(data)
    t_addr, t_off, _ = secs[".text"]
    r_addr, r_off, _ = secs[".rodata"]
    fde_map = load_fde_map()

    fn_rows = []
    for name, s, e in FUNCTIONS:
        if fde_map.get(s) != e:
            raise ValueError(f"FDE mismatch for {name}: got {fde_map.get(s)}, expected 0x{e:x}")
        body = data[t_off + (s - t_addr) : t_off + (e - t_addr)]
        fn_rows.append(
            {
                "name": name,
                "start_va": f"0x{s:x}",
                "end_va": f"0x{e:x}",
                "size": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
            }
        )

    f64_rows = []
    for name, va, expected_val, expected_bits in RODATA_F64_ANCHORS:
        raw = data[r_off + (va - r_addr) : r_off + (va - r_addr) + 8]
        bits = f"0x{struct.unpack('<Q', raw)[0]:016x}"
        val = struct.unpack("<d", raw)[0]
        if bits != expected_bits:
            raise ValueError(f"rodata f64 mismatch for {name}: got {bits}, expected {expected_bits}")
        f64_rows.append(
            {
                "name": name,
                "va": f"0x{va:x}",
                "bits": bits,
                "value": "inf" if val == float("inf") else val,
            }
        )

    str_rows = []
    for name, va, expected_text in RODATA_STR_ANCHORS:
        raw = data[r_off + (va - r_addr) : r_off + (va - r_addr) + len(expected_text)]
        actual = raw.decode("ascii")
        if actual != expected_text:
            raise ValueError(f"rodata str mismatch for {name}: got {actual!r}")
        str_rows.append({"name": name, "va": f"0x{va:x}", "length": len(actual), "text": actual})

    win_rows = []
    for name, fn, s, e, exp_hex in WINDOWS:
        raw = data[t_off + (s - t_addr) : t_off + (e - t_addr)]
        if raw.hex() != exp_hex:
            raise ValueError(f"window bytes mismatch for {name}: got {raw.hex()}, expected {exp_hex}")
        win_rows.append(
            {
                "name": name,
                "function": fn,
                "start_va": f"0x{s:x}",
                "end_va": f"0x{e:x}",
                "size": len(raw),
                "hex": raw.hex(),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        )

    return {
        "schema_version": 1,
        "work_item": "RE-008-node115-staking-rewards-and-decay",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        },
        "summary": {
            "functions": len(fn_rows),
            "total_function_bytes": sum(r["size"] for r in fn_rows),
            "rodata_f64_anchors": len(f64_rows),
            "rodata_str_anchors": len(str_rows),
            "instruction_windows": len(win_rows),
            "total_window_bytes": sum(r["size"] for r in win_rows),
        },
        "functions": fn_rows,
        "rodata_f64_anchors": f64_rows,
        "rodata_str_anchors": str_rows,
        "windows": win_rows,
    }


def verify_records(records: dict[str, object], data: bytes) -> None:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    tb = records["target_binary"]
    if tb["sha256"] != EXPECTED_BINARY_SHA256 or tb["size"] != EXPECTED_BINARY_SIZE:
        raise ValueError("target_binary metadata mismatch")
    if hashlib.sha256(data).hexdigest() != EXPECTED_BINARY_SHA256:
        raise ValueError("on-disk binary SHA-256 mismatch")
    rebuilt = build_records(data)
    if rebuilt != records:
        raise ValueError("rebuilt records diverge from committed records.json")


def run_negative_controls(records: dict[str, object], data: bytes) -> int:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    mutations = []

    m1 = copy.deepcopy(records)
    m1["functions"][0]["sha256"] = "0" * 64
    mutations.append(("corrupted_function_sha256", m1))

    m2 = copy.deepcopy(records)
    m2["rodata_f64_anchors"][2]["bits"] = "0x3ff0000000000000"
    mutations.append(("corrupted_emission_base_factor", m2))

    m3 = copy.deepcopy(records)
    m3["windows"][0]["hex"] = "00" * m3["windows"][0]["size"]
    mutations.append(("corrupted_window_bytes", m3))

    m4 = copy.deepcopy(records)
    m4["rodata_str_anchors"][0]["text"] = "wrong_timer"
    mutations.append(("corrupted_rodata_str", m4))

    for name, mutated in mutations:
        try:
            verify_records(mutated, data)
        except ValueError:
            continue
        raise AssertionError(f"negative control {name} was unexpectedly accepted")
    return len(mutations)


def main() -> int:
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    data = BINARY_PATH.read_bytes()
    if args.write:
        records = build_records(data)
        RECORDS_PATH.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        verify_records(records, data)
    else:
        records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        verify_records(records, data)

    neg = run_negative_controls(records, data) if args.self_test else 0
    s = records["summary"]
    print(
        f"RE-008-node115-staking-rewards-and-decay verified: "
        f"{s['functions']} FDEs ({s['total_function_bytes']} B), "
        f"{s['rodata_f64_anchors']} f64 anchors, "
        f"{s['rodata_str_anchors']} str anchors, "
        f"{s['instruction_windows']} windows ({s['total_window_bytes']} B)"
        + (f", {neg}/{neg} negative controls rejected." if args.self_test else ".")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
