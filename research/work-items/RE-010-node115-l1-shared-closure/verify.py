#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-010-node115-l1-shared-closure."""

from __future__ import annotations

import argparse
import bisect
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
FDE_TSV_PATH = REPO / "work" / "index" / "node-115-fde.tsv"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105_896_032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

LEA_RIP_RE = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")

BUSINESS_FDES: list[tuple[str, int, str]] = [
    ("chain_ext_sandbox_init", 0x46E7FF0, "l1/src/chain_ext.rs Sandbox 4-address BTreeSet lazy initializer"),
    ("chain_ext_mainnet_init", 0x46E83C0, "l1/src/chain_ext.rs Mainnet 4-address BTreeSet lazy initializer"),
    ("chain_ext_testnet_init", 0x46E87C0, "l1/src/chain_ext.rs Testnet 4-address BTreeSet lazy initializer"),
    ("nonce_set_check", 0x4228080, "l1/src/nonce_set.rs 7-rule nonce ring admission validator"),
    ("nonce_set_admit_wrapper", 0x4228310, "l1/src/nonce_set.rs 100/400 window selector and admit wrapper"),
    ("nonce_set_expanded_set_b", 0x421A3C0, "l1/src/nonce_set.rs 8-address expanded nonce window set B"),
    ("nonce_set_expanded_set_a", 0x421A520, "l1/src/nonce_set.rs 8-address expanded nonce window set A"),
    ("hyperliquidity_price_tick", 0x3BE2A50, "l1/src/hyperliquidity.rs 5-sig-digit price tick helper"),
    ("hyperliquidity_generate_ladder", 0x38BDDF0, "l1/src/hyperliquidity.rs 1.003x ladder generator"),
    ("hyperliquidity_funding_cost", 0x38BCB80, "l1/src/hyperliquidity.rs checked funding cost sum"),
    ("hyperliquidity_market_cap_band", 0x38BCAA0, "l1/src/hyperliquidity.rs market-cap band check"),
    ("decimal_scaler_core", 0x421E9D0, "l1-shared 96-bit decimal-to-u64 amount scaler"),
    ("decimal_from_binary_exp", 0x5C43C60, "l1-shared binary-exponent-to-Decimal96 converter"),
    ("decimal_from_f64", 0x43099F0, "l1-shared f64-to-Decimal96 parser"),
]

INSTRUCTION_ANCHORS: list[tuple[str, int, str]] = [
    ("chain_ext_jump_dispatch", 0x46F3FC5, "400fb6c7488d0d04530efc486304814801c8"),
    ("chain_ext_local_panic", 0x46F401E, "488d3d81a60efc488d1504f8d901be1b000000ff1581b6de01"),
    ("utils_rmp_keccak_sponge_init", 0x38D2DAD, "48c78424f00000008800000066c78424f80000000100"),
    ("utils_rmp_sha256_iv_load", 0x38D299D, "0f100d3c51b8fc0f294c24400f10154051b8fc"),
    ("utils_hard_link_inode_cmp", 0x38D7F86, "483b5c24687520483b6c2470751931c0"),
    ("nonce_set_de_strict_asc_loop", 0x4227E10, "4c39c2740f4c8b4af84c3b0a488d520872eeeb20"),
    ("raw_sig_tracker_bucket_cap_cmp", 0x368B335, "488d35fcd7dd02e88f70cc00483d97080000"),
    ("simulate_panic_explicit_panic_call", 0x2BDF881, "84c90f85b9faffff488d3d03bbbffd488d1559368b03be0e000000"),
    ("bole_user_state_loc_check", 0x2BB99D2, "488d15ff3b8903488dbc24800000004c89e6ff1546de9203"),
    ("agent_tracker_indexmap_stride_38", 0x3BE7A47, "488b78f84839ef0f83c5030000486bc7384901c6"),
    ("hyperliquidity_seed_max_levels", 0x38BC000, "554157415641554154534881ec080100"),
]

RODATA_LITERALS: list[tuple[str, int, str]] = [
    ("chain_ext_invalid_chain", 0x7DE6A6, "invalid chain"),
    ("simulate_panic_explicit_panic", 0x7DB393, "explicit panic"),
    ("utils_hard_link_temp_prefix", 0x439E44, "utils_hard_link_and_replace/"),
    ("nonce_set_invariant_label", 0x7C958C, "nonce invariant"),
]

RODATA_CONSTANTS: list[tuple[str, int, str]] = [
    ("sha256_iv", 0x457AE0, "67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b"),
    ("chain_ext_jump_table", 0x7D92D4, "4aadf10305adf10333adf1031cadf103"),
    (
        "chain_ext_mainnet_rodata_addrs",
        0x7DB81E,
        "80f0cd23da5bf3a0101110cfd0f89c8a69a1384da82fe73bbd768bc15d1ef2f6142a21ff8bd762addf35aee8ef5658686142acd1e5ab5dbcdf8c51e8",
    ),
    (
        "chain_ext_sandbox_rodata_addrs",
        0x7DB85A,
        "a40cf273de4f77278b911dd4c6a023d60647d979a89a7f8ab7bcf9c57542e22dc0e4b768b0101762f027b2abfa8de836d8cdcce22af88bb8aacef849",
    ),
    (
        "chain_ext_testnet_rodata_addrs",
        0x7DB896,
        "3c83a5cae32a05e88ca6a0350edb540194851a764dbf394da4b348b88e8090d22051af83e4cbaef4946bf3135c7d15e4462b510f74b6e304aabb5b21",
    ),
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
    _exact_list(BUSINESS_FDES, "business fdes")
    _exact_pinned(BUSINESS_FDES, "business fdes")
    _exact_path(COMPONENTS_PATH, "components path")
    _exact_path(FDE_TSV_PATH, "fde tsv path")
    _exact_path(HERE, "here")
    _exact_list(INSTRUCTION_ANCHORS, "instruction anchors")
    _exact_pinned(INSTRUCTION_ANCHORS, "instruction anchors")
    if type(LEA_RIP_RE).__name__ != "Pattern":
        raise ValueError("lea rip re must be an exact pattern")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO, "repo")
    _exact_list(RODATA_CONSTANTS, "rodata constants")
    _exact_pinned(RODATA_CONSTANTS, "rodata constants")
    _exact_list(RODATA_LITERALS, "rodata literals")
    _exact_pinned(RODATA_LITERALS, "rodata literals")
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


def load_fde_index() -> tuple[dict[int, int], list[tuple[int, int]]]:
    fdes: dict[int, int] = {}
    ordered: list[tuple[int, int]] = []
    with FDE_TSV_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                s = int(parts[0], 16)
                e = int(parts[1], 16)
                fdes[s] = e
                ordered.append((s, e))
    ordered.sort()
    return fdes, ordered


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


def scan_l1_shared_locations(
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
                    if path_str.endswith(".rs") and classify_l1_path(path_str, components) == "l1-shared":
                        locs[r_offset] = (path_str, line, col)
    return locs


def scan_location_referencing_fdes(
    data: bytes,
    sections: dict[str, tuple[int, int, int]],
    ordered_fdes: list[tuple[int, int]],
    loc_vas: set[int],
) -> dict[int, list[int]]:
    _exact_image_data(data, "data")
    _exact_dict(sections, "sections")
    if type(ordered_fdes) not in (list, tuple):
        raise ValueError("ordered_fdes must be an exact list or tuple")
    if type(loc_vas) is not set:
        raise ValueError("loc_vas must be an exact set")
    text_va, text_off, text_sz = sections[".text"]
    text = data[text_off : text_off + text_sz]
    fde_starts = [s for s, _ in ordered_fdes]
    fde_to_locs: dict[int, set[int]] = {}
    for m in LEA_RIP_RE.finditer(text):
        i = m.start()
        if i + 7 > len(text):
            continue
        disp = struct.unpack_from("<i", text, i + 3)[0]
        target = text_va + i + 7 + disp
        if target in loc_vas:
            ins_va = text_va + i
            idx = bisect.bisect_right(fde_starts, ins_va) - 1
            if idx >= 0 and ordered_fdes[idx][0] <= ins_va < ordered_fdes[idx][1]:
                fde_to_locs.setdefault(ordered_fdes[idx][0], set()).add(target)
    return {s: sorted(vas) for s, vas in sorted(fde_to_locs.items())}


def build_records(
    data: bytes,
    fdes: dict[int, int],
    observed_locs: dict[int, tuple[str, int, int]],
    fde_to_locs: dict[int, list[int]],
) -> dict:
    _exact_image_data(data, "data")
    _exact_dict(fdes, "fdes")
    _exact_dict(observed_locs, "observed_locs")
    _exact_dict(fde_to_locs, "fde_to_locs")
    obs_files = sorted({f for f, _, _ in observed_locs.values()})
    loc_rows = [
        {"va": hex(va), "file": f, "line": ln, "col": col}
        for va, (f, ln, col) in sorted(observed_locs.items(), key=lambda kv: (kv[1][0], kv[1][1], kv[0]))
    ]
    loc_fde_rows = []
    loc_bytes = 0
    for s, vas in sorted(fde_to_locs.items()):
        e = fdes[s]
        sz = e - s
        loc_bytes += sz
        files = sorted({observed_locs[v][0] for v in vas})
        loc_fde_rows.append(
            {
                "start": hex(s),
                "end": hex(e),
                "size": sz,
                "location_vas": [hex(v) for v in vas],
                "source_files": files,
            }
        )
    biz_rows = []
    biz_bytes = 0
    for name, s, role in BUSINESS_FDES:
        e = fdes[s]
        sz = e - s
        biz_bytes += sz
        biz_rows.append({"name": name, "start": hex(s), "end": hex(e), "size": sz, "role": role})
    return {
        "work_item": "RE-010-node115-l1-shared-closure",
        "component": "l1-shared",
        "target_binary": {
            "path": TARGET_REL,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "coordinate_system": "ELF64 linked virtual address",
        },
        "observed_source_files": obs_files,
        "location_count": len(loc_rows),
        "locations": loc_rows,
        "l1_shared_location_fdes": loc_fde_rows,
        "l1_shared_business_fdes": biz_rows,
        "instruction_anchors": [
            {"name": name, "va": hex(va), "hex": hx} for name, va, hx in INSTRUCTION_ANCHORS
        ],
        "rodata_literals": [
            {"name": name, "va": hex(va), "ascii": txt} for name, va, txt in RODATA_LITERALS
        ],
        "rodata_constants": [
            {"name": name, "va": hex(va), "hex": hx} for name, va, hx in RODATA_CONSTANTS
        ],
        "summary": {
            "observed_source_files": len(obs_files),
            "location_count": len(loc_rows),
            "l1_shared_location_fdes": len(loc_fde_rows),
            "l1_shared_location_fde_bytes": loc_bytes,
            "l1_shared_business_fdes": len(biz_rows),
            "l1_shared_business_fde_bytes": biz_bytes,
            "combined_unique_fdes": len(loc_fde_rows) + len(biz_rows),
            "combined_unique_fde_bytes": loc_bytes + biz_bytes,
        },
    }


def verify_records(
    records: dict,
    data: bytes,
    sections: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
    observed_locs: dict[int, tuple[str, int, int]],
    fde_to_locs: dict[int, list[int]],
) -> None:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    _exact_dict(sections, "sections")
    _exact_dict(fdes, "fdes")
    _exact_dict(observed_locs, "observed_locs")
    _exact_dict(fde_to_locs, "fde_to_locs")
    tb = records["target_binary"]
    if len(data) != tb["size"] or tb["size"] != TARGET_SIZE:
        raise AssertionError("binary size mismatch")
    if hashlib.sha256(data).hexdigest() != tb["sha256"] or tb["sha256"] != TARGET_SHA256:
        raise AssertionError("binary sha256 mismatch")

    obs_files = sorted({f for f, _, _ in observed_locs.values()})
    if len(observed_locs) != records["location_count"]:
        raise AssertionError(f"location_count mismatch: {len(observed_locs)} != {records['location_count']}")
    if obs_files != records["observed_source_files"]:
        raise AssertionError(f"observed_source_files mismatch: {obs_files}")

    recorded_locs = {
        int(loc["va"], 16): (loc["file"], int(loc["line"]), int(loc["col"]))
        for loc in records["locations"]
    }
    if recorded_locs != observed_locs:
        raise AssertionError("recorded locations do not match ELF .data.rel.ro Locations")

    loc_starts: set[int] = set()
    loc_bytes = 0
    for entry in records["l1_shared_location_fdes"]:
        s = int(entry["start"], 16)
        e = int(entry["end"], 16)
        sz = int(entry["size"])
        if s in loc_starts:
            raise AssertionError(f"duplicate location FDE 0x{s:x}")
        loc_starts.add(s)
        if e - s != sz or fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch at 0x{s:x}")
        loc_bytes += sz
    if loc_starts != set(fde_to_locs.keys()):
        raise AssertionError(
            f"location FDE completeness mismatch: recorded={len(loc_starts)} vs elf={len(fde_to_locs)}"
        )

    biz_starts: set[int] = set()
    biz_bytes = 0
    for entry in records["l1_shared_business_fdes"]:
        s = int(entry["start"], 16)
        e = int(entry["end"], 16)
        sz = int(entry["size"])
        if s in biz_starts or s in loc_starts:
            raise AssertionError(f"duplicate or overlapping business FDE 0x{s:x}")
        biz_starts.add(s)
        if e - s != sz or fdes.get(s) != e:
            raise AssertionError(f"business FDE mismatch for {entry['name']} at 0x{s:x}")
        biz_bytes += sz

    sm = records["summary"]
    if (
        sm["observed_source_files"] != len(obs_files)
        or sm["location_count"] != len(observed_locs)
        or sm["l1_shared_location_fdes"] != len(loc_starts)
        or sm["l1_shared_location_fde_bytes"] != loc_bytes
        or sm["l1_shared_business_fdes"] != len(biz_starts)
        or sm["l1_shared_business_fde_bytes"] != biz_bytes
        or sm["combined_unique_fdes"] != len(loc_starts) + len(biz_starts)
        or sm["combined_unique_fde_bytes"] != loc_bytes + biz_bytes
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

    for lit in records["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        if not (ro_va <= va and va + len(want) <= ro_va + ro_sz):
            raise AssertionError(f"literal out of .rodata: {lit['name']}")
        got = data[ro_off + (va - ro_va) : ro_off + (va - ro_va) + len(want)]
        if got != want:
            raise AssertionError(f"literal mismatch for {lit['name']}: {got!r} != {want!r}")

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
    fde_to_locs: dict[int, list[int]],
) -> int:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    _exact_dict(sections, "sections")
    _exact_dict(fdes, "fdes")
    _exact_dict(observed_locs, "observed_locs")
    _exact_dict(fde_to_locs, "fde_to_locs")
    mutations = [
        ("bad_loc_count", lambda r: r.update({"location_count": r["location_count"] + 1})),
        (
            "bad_fde_end",
            lambda r: r["l1_shared_business_fdes"][0].update({"end": "0x46e83b9", "size": 969}),
        ),
        (
            "bad_opcode",
            lambda r: r["instruction_anchors"][0].update({"hex": "400fb6c7488d0d04530efc486304814801c9"}),
        ),
        (
            "bad_literal",
            lambda r: r["rodata_literals"][0].update({"ascii": "invalid chaiX"}),
        ),
        (
            "bad_constant",
            lambda r: r["rodata_constants"][0].update({"hex": "00" + r["rodata_constants"][0]["hex"][2:]}),
        ),
    ]
    rejected = 0
    for name, mutate in mutations:
        bad = copy.deepcopy(records)
        mutate(bad)
        try:
            verify_records(bad, data, sections, fdes, observed_locs, fde_to_locs)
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
    fdes, ordered_fdes = load_fde_index()
    observed_locs = scan_l1_shared_locations(data, sections, components)
    fde_to_locs = scan_location_referencing_fdes(data, sections, ordered_fdes, set(observed_locs.keys()))

    if args.generate:
        records = build_records(data, fdes, observed_locs, fde_to_locs)
        RECORDS_PATH.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    else:
        records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))

    verify_records(records, data, sections, fdes, observed_locs, fde_to_locs)
    neg = 0
    if args.self_test:
        neg = run_negative_controls(records, data, sections, fdes, observed_locs, fde_to_locs)
    sm = records["summary"]
    print(
        f"PASS: l1-shared closure verified — {sm['observed_source_files']}/8 files, "
        f"{sm['location_count']}/13 Locations, "
        f"{sm['l1_shared_location_fdes']}/39 Location FDEs ({sm['l1_shared_location_fde_bytes']} B), "
        f"{sm['l1_shared_business_fdes']}/14 business FDEs ({sm['l1_shared_business_fde_bytes']} B), "
        f"combined {sm['combined_unique_fdes']} unique FDEs ({sm['combined_unique_fde_bytes']} B), "
        f"{neg}/5 negative controls rejected"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
