#!/usr/bin/env python3
"""Static binary verifier for RE-008-node115-staking-governance-and-requirements."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
RECORDS_PATH = HERE / "records.json"
FDE_TSV_PATH = REPO / "work" / "index" / "node-115-fde.tsv"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032

FDE_SPECS: list[tuple[str, int]] = [
    ("gov_vote", 0x3C33F10),
    ("prune_expired_proposals", 0x3C33520),
    ("stake_requirement_iter_next", 0x294CEB0),
    ("stake_requirement_collect_a", 0x235A050),
    ("stake_requirement_collect_b", 0x5B7A610),
    ("stake_requirement_collect_c", 0x5B9C890),
    ("stake_requirement_count_category", 0x2C58C70),
    ("stake_requirement_iter_b", 0x543EF80),
    ("stake_requirement_iter_c", 0x543FFC0),
    ("staking_validator_stake_rollup", 0x3DD9480),
    ("staking_saturating_sum_stakes", 0x4351DE0),
]

WINDOW_SPECS: list[tuple[str, int, int]] = [
    ("gov_vote_4x_boost_shift_guard", 0x3C343CB, 0x3C343E2),
    ("gov_vote_ended_tag_0x117", 0x3C340B5, 0x3C340CF),
    ("gov_vote_dup_and_zero_tags", 0x3C3431E, 0x3C34330),
    ("gov_vote_ok_tag_0x1a2", 0x3C3476E, 0x3C3477D),
    ("gov_prune_ge_end_time", 0x3C336E8, 0x3C33704),
    ("stake_req_table_mul_checked", 0x294CF53, 0x294CF6A),
    ("staking_rollup_saturating_add", 0x4351E40, 0x4351E4F),
]

EXPECTED_STAKE_TABLE: list[tuple[int, list[int]]] = [
    (0x457D00, [100_000, 10_000_000_000, 10_000_000_000, 50_000_000_000_000]),
    (0x457B00, [50_000, 20_000_000_000_000, 5_000_000_000, 20_000_000_000_000]),
    (0x457F00, [200_000, 50_000_000_000_000, 10_000_000_000, 50_000_000_000_000]),
    (0x457D00, [100_000, 10_000_000_000, 10_000_000_000, 50_000_000_000_000]),
]

EXPECTED_CATEGORY_ARMS = [0x2C58C9F, 0x2C58E0F, 0x2C58CEE, 0x2C58DCD]

EXPECTED_USER_ERRORS: list[tuple[int, int, str]] = [
    (0xC5, 0x46EFD79, "Mul result error"),
    (0x114, 0x46F2307, "Proposal does not exist"),
    (0x115, 0x46F27EC, "Already voted"),
    (0x116, 0x46F0DD8, "Insufficient delegations to vote"),
    (0x117, 0x46F043B, "Voting on the proposal has already ended."),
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
    _exact_list(EXPECTED_CATEGORY_ARMS, "expected category arms")
    _exact_pinned(EXPECTED_CATEGORY_ARMS, "expected category arms")
    _exact_list(EXPECTED_STAKE_TABLE, "expected stake table")
    _exact_pinned(EXPECTED_STAKE_TABLE, "expected stake table")
    _exact_list(EXPECTED_USER_ERRORS, "expected user errors")
    _exact_pinned(EXPECTED_USER_ERRORS, "expected user errors")
    _exact_list(FDE_SPECS, "fde specs")
    _exact_pinned(FDE_SPECS, "fde specs")
    _exact_path(FDE_TSV_PATH, "fde tsv path")
    _exact_path(HERE, "here")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO, "repo")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_list(WINDOW_SPECS, "window specs")
    _exact_pinned(WINDOW_SPECS, "window specs")

def parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    _exact_image_data(data, "data")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sections: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, off
        )
        end = data.index(b"\x00", shstr_off + sh_name)
        sections[data[shstr_off + sh_name : end].decode("ascii")] = (sh_addr, sh_offset, sh_size)
    return sections


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def slice_va(data: bytes, sec: tuple[int, int, int], s: int, e: int) -> bytes:
    _exact_image_data(data, "data")
    if type(sec) not in (list, tuple):
        raise ValueError("sec must be an exact list or tuple")
    _exact_int(s, "s", 1 << 512, -(1 << 512))
    _exact_int(e, "e", 1 << 512, -(1 << 512))
    va, off, sz = sec
    if not (va <= s <= e <= va + sz):
        raise AssertionError(f"VA range 0x{s:x}..0x{e:x} outside section 0x{va:x}..0x{va+sz:x}")
    return data[off + (s - va) : off + (e - va)]


def build_records(data: bytes, secs: dict[str, tuple[int, int, int]], fdes: dict[int, int]) -> dict:
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    _exact_dict(fdes, "fdes")
    text_sec = secs[".text"]
    ro_sec = secs[".rodata"]

    fde_rows = []
    total_fde_bytes = 0
    for name, s in FDE_SPECS:
        e = fdes[s]
        b = slice_va(data, text_sec, s, e)
        total_fde_bytes += len(b)
        fde_rows.append(
            {
                "name": name,
                "start_va": f"0x{s:x}",
                "end_va": f"0x{e:x}",
                "size": len(b),
                "sha256": hashlib.sha256(b).hexdigest(),
            }
        )

    win_rows = []
    for name, s, e in WINDOW_SPECS:
        b = slice_va(data, text_sec, s, e)
        win_rows.append(
            {
                "name": name,
                "start_va": f"0x{s:x}",
                "end_va": f"0x{e:x}",
                "size": len(b),
                "bytes_hex": b.hex(),
            }
        )

    stake_rows = []
    for cat in range(4):
        rel = struct.unpack_from("<i", slice_va(data, ro_sec, 0x602D1C + cat * 4, 0x602D1C + (cat + 1) * 4), 0)[0]
        row_va = 0x602D1C + rel
        vals = list(struct.unpack_from("<4Q", slice_va(data, ro_sec, row_va, row_va + 32), 0))
        stake_rows.append({"category": cat, "row_va": f"0x{row_va:x}", "chains": vals})

    cat_arms = []
    for cat in range(4):
        rel = struct.unpack_from("<i", slice_va(data, ro_sec, 0x60AEEC + cat * 4, 0x60AEEC + (cat + 1) * 4), 0)[0]
        cat_arms.append({"category": cat, "arm_va": f"0x{0x60AEEC + rel:x}"})

    user_errors = []
    for tag, exp_arm, exp_msg in EXPECTED_USER_ERRORS:
        rel = struct.unpack_from("<i", slice_va(data, ro_sec, 0x7D8C1C + tag * 4, 0x7D8C1C + (tag + 1) * 4), 0)[0]
        arm_va = 0x7D8C1C + rel
        if arm_va != exp_arm:
            raise AssertionError(f"UserError 0x{tag:x} arm mismatch: 0x{arm_va:x} != 0x{exp_arm:x}")
        user_errors.append({"tag": tag, "tag_hex": f"0x{tag:x}", "arm_va": f"0x{arm_va:x}", "message": exp_msg})

    return {
        "schema_version": 1,
        "work_item": "RE-008-node115-staking-governance-and-requirements",
        "target_binary": {
            "path": TARGET_REL,
            "size": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "summary": {
            "fde_count": len(fde_rows),
            "fde_total_bytes": total_fde_bytes,
            "instruction_windows": len(win_rows),
            "stake_requirement_rows": len(stake_rows),
            "user_error_anchors": len(user_errors),
        },
        "fdes": fde_rows,
        "instruction_windows": win_rows,
        "stake_requirement_table": {
            "offset_table_va": "0x602d1c",
            "category_jump_table_va": "0x60aeec",
            "rows": stake_rows,
            "category_arms": cat_arms,
        },
        "user_error_anchors": {
            "jump_table_va": "0x7d8c1c",
            "entries": user_errors,
        },
    }


def verify_records(records: dict, data: bytes, secs: dict[str, tuple[int, int, int]], fdes: dict[int, int]) -> None:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    _exact_dict(fdes, "fdes")
    tb = records["target_binary"]
    if len(data) != tb["size"] or hashlib.sha256(data).hexdigest() != tb["sha256"]:
        raise AssertionError("target binary identity mismatch")

    text_sec = secs[".text"]
    ro_sec = secs[".rodata"]

    tot_fde = 0
    for row in records["fdes"]:
        s = int(row["start_va"], 16)
        e = int(row["end_va"], 16)
        if fdes.get(s) != e or e - s != row["size"]:
            raise AssertionError(f"FDE mismatch for {row['name']}")
        b = slice_va(data, text_sec, s, e)
        if hashlib.sha256(b).hexdigest() != row["sha256"]:
            raise AssertionError(f"FDE sha256 mismatch for {row['name']}")
        tot_fde += len(b)

    for w in records["instruction_windows"]:
        s = int(w["start_va"], 16)
        e = int(w["end_va"], 16)
        b = slice_va(data, text_sec, s, e)
        if len(b) != w["size"] or b.hex() != w["bytes_hex"]:
            raise AssertionError(f"instruction window mismatch for {w['name']}")

    # Check 4x4 stake requirement table
    st = records["stake_requirement_table"]
    off_tbl = int(st["offset_table_va"], 16)
    for idx, (row, (exp_row_va, exp_vals)) in enumerate(zip(st["rows"], EXPECTED_STAKE_TABLE)):
        rel = struct.unpack_from("<i", slice_va(data, ro_sec, off_tbl + idx * 4, off_tbl + (idx + 1) * 4), 0)[0]
        row_va = off_tbl + rel
        vals = list(struct.unpack_from("<4Q", slice_va(data, ro_sec, row_va, row_va + 32), 0))
        if row_va != exp_row_va or int(row["row_va"], 16) != row_va or vals != exp_vals or row["chains"] != exp_vals:
            raise AssertionError(f"stake requirement table mismatch at category {idx}")

    cat_tbl = int(st["category_jump_table_va"], 16)
    for idx, (arm_rec, exp_arm) in enumerate(zip(st["category_arms"], EXPECTED_CATEGORY_ARMS)):
        rel = struct.unpack_from("<i", slice_va(data, ro_sec, cat_tbl + idx * 4, cat_tbl + (idx + 1) * 4), 0)[0]
        arm_va = cat_tbl + rel
        if arm_va != exp_arm or int(arm_rec["arm_va"], 16) != arm_va:
            raise AssertionError(f"category jump table mismatch at category {idx}")

    # Check UserError jump table + exact .rodata string target in each arm
    ue = records["user_error_anchors"]
    jt = int(ue["jump_table_va"], 16)
    for entry in ue["entries"]:
        tag = int(entry["tag"])
        rel = struct.unpack_from("<i", slice_va(data, ro_sec, jt + tag * 4, jt + (tag + 1) * 4), 0)[0]
        arm_va = jt + rel
        if arm_va != int(entry["arm_va"], 16):
            raise AssertionError(f"UserError arm mismatch for tag 0x{tag:x}")
        arm_bytes = slice_va(data, text_sec, arm_va, arm_va + 0x40)
        msg_bytes = entry["message"].encode("ascii")
        # Locate RIP-relative LEA in the arm pointing to msg_bytes in .rodata
        matched_msg = False
        ro_va, ro_off, ro_sz = ro_sec
        for i in range(len(arm_bytes) - 7):
            if arm_bytes[i] in (0x48, 0x4C) and arm_bytes[i + 1] == 0x8D and (arm_bytes[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", arm_bytes, i + 3)[0]
                tva = arm_va + i + 7 + disp
                if ro_va <= tva and tva + len(msg_bytes) <= ro_va + ro_sz:
                    if data[ro_off + (tva - ro_va) : ro_off + (tva - ro_va) + len(msg_bytes)] == msg_bytes:
                        matched_msg = True
                        break
        if not matched_msg:
            raise AssertionError(f"UserError message {entry['message']!r} not anchored in arm 0x{arm_va:x}")

    sm = records["summary"]
    if (
        sm["fde_count"] != len(records["fdes"])
        or sm["fde_total_bytes"] != tot_fde
        or sm["instruction_windows"] != len(records["instruction_windows"])
        or sm["stake_requirement_rows"] != len(st["rows"])
        or sm["user_error_anchors"] != len(ue["entries"])
    ):
        raise AssertionError("summary count mismatch")


def run_negative_controls(records: dict, data: bytes, secs: dict[str, tuple[int, int, int]], fdes: dict[int, int]) -> int:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    _exact_dict(fdes, "fdes")
    def mut_fde_sha(r: dict) -> None:
        r["fdes"][0]["sha256"] = "0" * 64

    def mut_window_bytes(r: dict) -> None:
        h = r["instruction_windows"][0]["bytes_hex"]
        r["instruction_windows"][0]["bytes_hex"] = ("ff" if not h.startswith("ff") else "00") + h[2:]

    def mut_stake_val(r: dict) -> None:
        r["stake_requirement_table"]["rows"][0]["chains"][3] += 1

    def mut_error_msg(r: dict) -> None:
        r["user_error_anchors"]["entries"][1]["message"] = "Wrong error text"

    rejected = 0
    for name, fn in [
        ("bad_fde_sha", mut_fde_sha),
        ("bad_window_bytes", mut_window_bytes),
        ("bad_stake_table_value", mut_stake_val),
        ("bad_user_error_msg", mut_error_msg),
    ]:
        m = copy.deepcopy(records)
        fn(m)
        try:
            verify_records(m, data, secs, fdes)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was NOT rejected")
    return rejected


def main() -> int:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    data = (REPO / TARGET_REL).read_bytes()
    secs = parse_elf_sections(data)
    fdes = load_fde_map()

    if args.write:
        records = build_records(data, secs, fdes)
        RECORDS_PATH.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    else:
        records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))

    verify_records(records, data, secs, fdes)
    sm = records["summary"]
    msg = (
        f"PASS: {sm['fde_count']}/{sm['fde_count']} FDEs ({sm['fde_total_bytes']} B), "
        f"{sm['instruction_windows']} windows, {sm['stake_requirement_rows']}x4 stake table, "
        f"{sm['user_error_anchors']} UserError anchors verified"
    )
    if args.self_test:
        neg = run_negative_controls(records, data, secs, fdes)
        msg += f", {neg}/{neg} negative controls rejected"
    print(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
