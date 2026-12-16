#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-010-node115-action-dispatch-closure."""

from __future__ import annotations

import argparse
import copy
import fnmatch
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
RECORDS_PATH = HERE / "records.json"
COMPONENTS_PATH = REPO / "research" / "components.json"
ARMS_TSV_PATH = REPO / "research" / "work-items" / "action-dispatch-router-115" / "arms.tsv"
ROUTER_RS_PATH = REPO / "src" / "action-dispatch" / "src" / "router.rs"
FDE_TSV_PATH = REPO / "work" / "index" / "node-115-fde.tsv"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105_896_032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CORE_DISPATCH_FDES: list[tuple[str, int, str]] = [
    ("central_action_router", 0x2BDA7C0, "Central 92-arm action router (jump table 0x609f00, flag 50 mask 0x501d)"),
    ("timed_action_router", 0x55F99B0, "Timed 92-arm action router (jump table 0x927b08, 17 arm shapes, arm 52 recursion)"),
    ("action_tag_selector", 0x2BDB5B0, "92-arm action tag selector (jump table 0x60a080, 36 targets)"),
    ("action_tag_classifier", 0x36C30F0, "92-arm action tag classifier (jump table 0x79afb0, 7 targets)"),
    ("action_tag_dispatcher", 0x2BDBAA0, "92-arm action tag dispatcher (jump table 0x60a360)"),
]

SHARED_ADMISSION_HELPER_FDES: list[tuple[str, int, str]] = [
    ("admission_alias_override", 0x2A8AB70, "Shared leading handler call 1: alias override lookup"),
    ("admission_hash_key", 0x4717440, "Shared leading handler call 2: 20-byte key hasher"),
    ("admission_probe_alias", 0x3ED25B0, "Shared leading handler call 3: alias table probe"),
    ("admission_check_1", 0x2C202B0, "Shared handler admission check 1 (0x1a2 success word)"),
    ("admission_check_2", 0x2C206B0, "Shared handler admission check 2 (0x1a2 success word)"),
]

ROUTER_CALLER_FDES: list[tuple[str, int, str]] = [
    ("router_caller_1", 0x27048A0, "Direct E8 caller of central router 0x2bda7c0 (2 sites: 0x2704c0c, 0x2704c54)"),
    ("router_caller_2", 0x2C69220, "Direct E8 caller of central router 0x2bda7c0 (2 sites: 0x2c69574, 0x2c69744)"),
    ("router_caller_3", 0x2C71250, "Direct E8 caller of central router 0x2bda7c0 (1 site: 0x2c719c3)"),
]

PRIOR_KEY_CLONE_VAS: set[int] = {
    0x2C05370,
    0x2C05C70,
    0x2C0E9A0,
    0x2C13570,
    0x2C14DE0,
    0x2C15220,
    0x2C16020,
    0x2C182B0,
    0x2C1AEE0,
    0x2C1C240,
}

INSTRUCTION_ANCHORS: list[tuple[str, int, str]] = [
    ("central_router_entry", 0x2BDA7C0, "554157415641554154534881ecb80000004989cf4989d449"),
    ("timed_router_entry", 0x55F99B0, "554157415641554154534881ec180100004d89cd4d89c449"),
    ("tag_selector_entry", 0x2BDB5B0, "534883ec304c8b064981e886000000b8140000004c0f42c0"),
    ("tag_classifier_entry", 0x36C30F0, "488b374881ee86000000b914000000480f42f131c0488d15"),
    ("tag_dispatcher_entry", 0x2BDBAA0, "554157415641554154534881ec180100004989cf4989d548"),
    ("prior_key_clone0_entry", 0x2C05370, "554157415641554154534881ecf800000048898c24d00000"),
    ("shared_admission_check1", 0x2C202B0, "554157415641554154534883ec584889"),
    ("shared_admission_check2", 0x2C206B0, "554157415641554154534881ec280100"),
]

RODATA_CONSTANTS: list[tuple[str, int, str]] = [
    ("central_router_jtab_head", 0x609F00, "4c095d02050e5d02830d5d02d10d5d02ba0c5d02b40e5d022c0f5d02eb0d5d02"),
    ("timed_router_jtab_head", 0x927B08, "231fcd046926cd048525cd040f26cd044824cd040628cd04b828cd043c26cd04"),
    ("tag_selector_jtab_head", 0x60A080, "75155d0275155d0269165d02a3175d029b165d0275155d0275155d02b8175d02"),
    ("tag_classifier_jtab_head", 0x79AFB0, "6581f2026581f2029081f2028d81f2028d81f2026581f2026581f2026581f202"),
    ("tag_dispatcher_jtab_head", 0x60A360, "cf175d02151f5d02311e5d02bb1e5d02f41c5d02b2205d0264215d02e81e5d02"),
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
    _exact_path(ARMS_TSV_PATH, "arms tsv path")
    _exact_path(COMPONENTS_PATH, "components path")
    _exact_list(CORE_DISPATCH_FDES, "core dispatch fdes")
    _exact_pinned(CORE_DISPATCH_FDES, "core dispatch fdes")
    _exact_path(FDE_TSV_PATH, "fde tsv path")
    _exact_path(HERE, "here")
    _exact_list(INSTRUCTION_ANCHORS, "instruction anchors")
    _exact_pinned(INSTRUCTION_ANCHORS, "instruction anchors")
    _exact_set(PRIOR_KEY_CLONE_VAS, "prior key clone vas")
    _exact_pinned(PRIOR_KEY_CLONE_VAS, "prior key clone vas")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO, "repo")
    _exact_list(RODATA_CONSTANTS, "rodata constants")
    _exact_pinned(RODATA_CONSTANTS, "rodata constants")
    _exact_list(ROUTER_CALLER_FDES, "router caller fdes")
    _exact_pinned(ROUTER_CALLER_FDES, "router caller fdes")
    _exact_path(ROUTER_RS_PATH, "router rs path")
    _exact_list(SHARED_ADMISSION_HELPER_FDES, "shared admission helper fdes")
    _exact_pinned(SHARED_ADMISSION_HELPER_FDES, "shared admission helper fdes")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    _exact_image_data(data, "data")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sections: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _t, _f, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        end = data.index(b"\x00", shstr_off + sh_name)
        sections[data[shstr_off + sh_name : end].decode("ascii")] = (sh_addr, sh_offset, sh_size)
    return sections


def load_fde_index() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def classify_l1_path(src_path: str, components: list[dict]) -> str:
    _exact_str(src_path, "src_path")
    if type(components) not in (list, tuple):
        raise ValueError("components must be an exact list or tuple")
    norm = "l1/" + src_path[len("l1/src/") :]
    for comp in components:
        for pat in comp["patterns"]:
            if fnmatch.fnmatch(norm, pat):
                return comp["id"]
    return "UNCLASSIFIED"


def scan_action_dispatch_locations(
    data: bytes, sections: dict[str, tuple[int, int, int]], components: list[dict]
) -> dict[int, tuple[str, int, int]]:
    _exact_image_data(data, "data")
    _exact_dict(sections, "sections")
    if type(components) not in (list, tuple):
        raise ValueError("components must be an exact list or tuple")
    ro_va, ro_off, ro_sz = sections[".rodata"]
    dr_va, dr_off, dr_sz = sections[".data.rel.ro"]
    rela_va, rela_off, rela_sz = sections[".rela.dyn"]
    locs: dict[int, tuple[str, int, int]] = {}
    for off in range(rela_off, rela_off + rela_sz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (
            (r_info & 0xFFFFFFFF) == 8
            and dr_va <= r_offset < dr_va + dr_sz
            and ro_va <= r_addend < ro_va + ro_sz
        ):
            raw = data[ro_off + (r_addend - ro_va) : ro_off + (r_addend - ro_va) + 96]
            if raw.startswith(b"l1/src/"):
                doff = dr_off + (r_offset - dr_va)
                slen, line, col = struct.unpack_from("<QII", data, doff + 8)
                if 10 <= slen <= 128 and 1 <= line <= 50000 and 1 <= col <= 500:
                    try:
                        path_str = data[
                            ro_off + (r_addend - ro_va) : ro_off + (r_addend - ro_va) + slen
                        ].decode("ascii")
                    except UnicodeDecodeError:
                        continue
                    if path_str.endswith(".rs") and classify_l1_path(path_str, components) == "action-dispatch":
                        locs[r_offset] = (path_str, line, col)
    return locs


def load_router_arms() -> list[tuple[int, int, int, str, bool]]:
    rows = []
    for line in ARMS_TSV_PATH.read_text(encoding="utf-8").splitlines()[1:]:
        parts = line.split("\t")
        rows.append((int(parts[0]), int(parts[1], 16), int(parts[2], 16), parts[3], parts[4] == "1"))
    return rows


def load_rust_router_handlers() -> dict[int, int]:
    text = ROUTER_RS_PATH.read_text(encoding="utf-8")
    out: dict[int, int] = {}
    for m in re.finditer(r"RouterArm\s*\{\s*index:\s*(\d+),\s*canonical_tag:\s*0x[0-9a-f]+,\s*handler_va:\s*(0x[0-9a-f]+)", text):
        out[int(m.group(1))] = int(m.group(2), 16)
    return out


def build_records(data: bytes, fdes: dict[int, int], arms: list[tuple[int, int, int, str, bool]]) -> dict:
    _exact_image_data(data, "data")
    _exact_dict(fdes, "fdes")
    if type(arms) not in (list, tuple):
        raise ValueError("arms must be an exact list or tuple")
    core_rows = []
    core_bytes = 0
    for name, s, role in CORE_DISPATCH_FDES:
        e = fdes[s]
        sz = e - s
        core_bytes += sz
        core_rows.append({"name": name, "start": hex(s), "end": hex(e), "size": sz, "role": role})

    handler_rows = []
    handler_bytes = 0
    for idx, tag, hva, arg_shape, gated in arms:
        e = fdes[hva]
        sz = e - hva
        handler_bytes += sz
        handler_rows.append(
            {
                "index": idx,
                "tag": hex(tag),
                "start": hex(hva),
                "end": hex(e),
                "size": sz,
                "arg_shape": arg_shape,
                "gated_by_flag_50": gated,
                "is_prior_key_clone": hva in PRIOR_KEY_CLONE_VAS,
            }
        )

    helper_rows = []
    helper_bytes = 0
    for name, s, role in SHARED_ADMISSION_HELPER_FDES:
        e = fdes[s]
        sz = e - s
        helper_bytes += sz
        helper_rows.append({"name": name, "start": hex(s), "end": hex(e), "size": sz, "role": role})

    caller_rows = []
    caller_bytes = 0
    for name, s, role in ROUTER_CALLER_FDES:
        e = fdes[s]
        sz = e - s
        caller_bytes += sz
        caller_rows.append({"name": name, "start": hex(s), "end": hex(e), "size": sz, "role": role})

    return {
        "work_item": "RE-010-node115-action-dispatch-closure",
        "component": "action-dispatch",
        "target_binary": {
            "path": TARGET_REL,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "coordinate_system": "ELF64 linked virtual address",
        },
        "observed_source_files": [],
        "location_count": 0,
        "location_note": (
            "Zero .data.rel.ro Location entries match l1/src/exchange/handlers/* or "
            "l1/src/exchange/impl_execute_action.rs in node #115 because those split paths were "
            "agent-created planning patterns (research/components.json); actual #115 dispatch lives "
            "in the 5 central dispatch/router FDEs, 92 router handler FDEs, 5 shared admission helpers, "
            "and 3 direct router-caller FDEs recorded here."
        ),
        "core_dispatch_fdes": core_rows,
        "router_handler_fdes": handler_rows,
        "shared_admission_helper_fdes": helper_rows,
        "router_caller_fdes": caller_rows,
        "instruction_anchors": [
            {"name": name, "va": hex(va), "hex": hx} for name, va, hx in INSTRUCTION_ANCHORS
        ],
        "rodata_constants": [
            {"name": name, "va": hex(va), "hex": hx} for name, va, hx in RODATA_CONSTANTS
        ],
        "summary": {
            "observed_source_files": 0,
            "location_count": 0,
            "core_dispatch_fdes": len(core_rows),
            "core_dispatch_fde_bytes": core_bytes,
            "router_handler_fdes": len(handler_rows),
            "router_handler_fde_bytes": handler_bytes,
            "prior_key_clone_count": sum(1 for r in handler_rows if r["is_prior_key_clone"]),
            "shared_admission_helper_fdes": len(helper_rows),
            "shared_admission_helper_fde_bytes": helper_bytes,
            "router_caller_fdes": len(caller_rows),
            "router_caller_fde_bytes": caller_bytes,
            "combined_unique_fdes": len(core_rows) + len(handler_rows) + len(helper_rows) + len(caller_rows),
            "combined_unique_fde_bytes": core_bytes + handler_bytes + helper_bytes + caller_bytes,
        },
    }


def verify_records(
    records: dict,
    data: bytes,
    sections: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
    observed_locs: dict[int, tuple[str, int, int]],
    arms: list[tuple[int, int, int, str, bool]],
    rust_handlers: dict[int, int],
) -> None:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    _exact_dict(sections, "sections")
    _exact_dict(fdes, "fdes")
    _exact_dict(observed_locs, "observed_locs")
    if type(arms) not in (list, tuple):
        raise ValueError("arms must be an exact list or tuple")
    _exact_dict(rust_handlers, "rust_handlers")
    tb = records["target_binary"]
    if len(data) != tb["size"] or tb["size"] != TARGET_SIZE:
        raise AssertionError("binary size mismatch")
    if hashlib.sha256(data).hexdigest() != tb["sha256"] or tb["sha256"] != TARGET_SHA256:
        raise AssertionError("binary sha256 mismatch")

    if len(observed_locs) != records["location_count"] or len(observed_locs) != 0:
        raise AssertionError(f"unexpected action-dispatch Locations: {len(observed_locs)}")
    if records["observed_source_files"] != []:
        raise AssertionError("observed_source_files must be empty")

    all_seen: set[int] = set()

    def check_group(entries: list[dict], label: str) -> tuple[int, int]:
        total = 0
        for entry in entries:
            s = int(entry["start"], 16)
            e = int(entry["end"], 16)
            sz = int(entry["size"])
            if s in all_seen:
                raise AssertionError(f"duplicate or overlapping FDE 0x{s:x} in {label}")
            all_seen.add(s)
            if e - s != sz or fdes.get(s) != e:
                raise AssertionError(f"FDE mismatch in {label} at 0x{s:x}")
            total += sz
        return len(entries), total

    c_cnt, c_bytes = check_group(records["core_dispatch_fdes"], "core_dispatch_fdes")
    h_cnt, h_bytes = check_group(records["router_handler_fdes"], "router_handler_fdes")
    a_cnt, a_bytes = check_group(records["shared_admission_helper_fdes"], "shared_admission_helper_fdes")
    r_cnt, r_bytes = check_group(records["router_caller_fdes"], "router_caller_fdes")

    if h_cnt != 92 or len(arms) != 92 or len(rust_handlers) != 92:
        raise AssertionError(f"expected 92 router handlers, got {h_cnt}/{len(arms)}/{len(rust_handlers)}")

    clone_count = 0
    for row, (idx, tag, hva, _shape, _gated) in zip(records["router_handler_fdes"], arms):
        if row["index"] != idx or int(row["tag"], 16) != tag or int(row["start"], 16) != hva:
            raise AssertionError(f"router arm {idx} mismatch against arms.tsv")
        if rust_handlers.get(idx) != hva:
            raise AssertionError(f"router.rs arm {idx} VA mismatch: {hex(rust_handlers.get(idx, 0))} != {hex(hva)}")
        if row["is_prior_key_clone"]:
            if row["size"] != 1087:
                raise AssertionError(f"prior-key clone {idx} expected 1087 B, got {row['size']}")
            clone_count += 1
    if clone_count != 10:
        raise AssertionError(f"expected 10 prior-key clones, got {clone_count}")

    sm = records["summary"]
    if (
        sm["core_dispatch_fdes"] != c_cnt
        or sm["core_dispatch_fde_bytes"] != c_bytes
        or sm["router_handler_fdes"] != h_cnt
        or sm["router_handler_fde_bytes"] != h_bytes
        or sm["prior_key_clone_count"] != clone_count
        or sm["shared_admission_helper_fdes"] != a_cnt
        or sm["shared_admission_helper_fde_bytes"] != a_bytes
        or sm["router_caller_fdes"] != r_cnt
        or sm["router_caller_fde_bytes"] != r_bytes
        or sm["combined_unique_fdes"] != len(all_seen)
        or sm["combined_unique_fde_bytes"] != c_bytes + h_bytes + a_bytes + r_bytes
    ):
        raise AssertionError("summary counts mismatch")

    text_va, text_off, text_sz = sections[".text"]
    ro_va, ro_off, ro_sz = sections[".rodata"]

    for anc in records["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        if not (text_va <= va and va + len(want) <= text_va + text_sz):
            raise AssertionError(f"anchor out of .text: {anc['name']}")
        got = data[text_off + (va - text_va) : text_off + (va - text_va) + len(want)]
        if got != want:
            raise AssertionError(f"anchor mismatch for {anc['name']}: {got.hex()} != {want.hex()}")

    for cst in records["rodata_constants"]:
        va = int(cst["va"], 16)
        want = bytes.fromhex(cst["hex"])
        if not (ro_va <= va and va + len(want) <= ro_va + ro_sz):
            raise AssertionError(f"constant out of .rodata: {cst['name']}")
        got = data[ro_off + (va - ro_va) : ro_off + (va - ro_va) + len(want)]
        if got != want:
            raise AssertionError(f"constant mismatch for {cst['name']}: {got.hex()} != {want.hex()}")


def run_negative_controls(
    records: dict,
    data: bytes,
    sections: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
    observed_locs: dict[int, tuple[str, int, int]],
    arms: list[tuple[int, int, int, str, bool]],
    rust_handlers: dict[int, int],
) -> int:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    if type(sections) not in (list, dict):
        raise ValueError("sections must be an exact list or dict")
    _exact_dict(fdes, "fdes")
    _exact_dict(observed_locs, "observed_locs")
    if type(arms) not in (list, tuple):
        raise ValueError("arms must be an exact list or tuple")
    _exact_dict(rust_handlers, "rust_handlers")
    mutations = [
        ("bad_loc_count", lambda r: r.update({"location_count": 1})),
        (
            "bad_handler_end",
            lambda r: r["router_handler_fdes"][0].update({"size": r["router_handler_fdes"][0]["size"] + 1}),
        ),
        (
            "bad_opcode",
            lambda r: r["instruction_anchors"][0].update({"hex": "00" + r["instruction_anchors"][0]["hex"][2:]}),
        ),
        (
            "bad_jtab_constant",
            lambda r: r["rodata_constants"][0].update({"hex": "ff" + r["rodata_constants"][0]["hex"][2:]}),
        ),
    ]
    rejected = 0
    for name, mutate in mutations:
        bad = copy.deepcopy(records)
        mutate(bad)
        try:
            verify_records(bad, data, sections, fdes, observed_locs, arms, rust_handlers)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} unexpectedly passed")
    return rejected


def main() -> int:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    components = json.loads(COMPONENTS_PATH.read_text(encoding="utf-8"))["components"]
    data = (REPO / TARGET_REL).read_bytes()
    sections = parse_elf_sections(data)
    fdes = load_fde_index()
    observed_locs = scan_action_dispatch_locations(data, sections, components)
    arms = load_router_arms()
    rust_handlers = load_rust_router_handlers()

    if args.generate:
        records = build_records(data, fdes, arms)
        RECORDS_PATH.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    else:
        records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))

    verify_records(records, data, sections, fdes, observed_locs, arms, rust_handlers)
    neg = 0
    if args.self_test:
        neg = run_negative_controls(records, data, sections, fdes, observed_locs, arms, rust_handlers)
    sm = records["summary"]
    print(
        f"PASS: action-dispatch closure verified — 0/0 split-path Locations, "
        f"{sm['core_dispatch_fdes']}/5 core dispatch FDEs ({sm['core_dispatch_fde_bytes']} B), "
        f"{sm['router_handler_fdes']}/92 router handler FDEs ({sm['router_handler_fde_bytes']} B, "
        f"{sm['prior_key_clone_count']}/10 prior-key clones), "
        f"{sm['shared_admission_helper_fdes']}/5 shared admission helpers ({sm['shared_admission_helper_fde_bytes']} B), "
        f"{sm['router_caller_fdes']}/3 router callers ({sm['router_caller_fde_bytes']} B), "
        f"combined {sm['combined_unique_fdes']} unique FDEs ({sm['combined_unique_fde_bytes']} B), "
        f"{neg}/4 negative controls rejected"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
