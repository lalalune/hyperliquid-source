#!/usr/bin/env python3
"""Verify node #115 constants (global_constants) gate-closure evidence and 12 CGU FDE byte matches."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
SOURCE_PATH = PACKET_DIR / "lib.rs"
RECORDS_PATH = PACKET_DIR / "records.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "research" / "work-items" / "RE-002-node115-std-census"))
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032

EXPECTED_AWS_NAMES = [
    "Ec", "DummyTokyo", "DummyTokyo2", "GaOnchain", "GbOnchain",
    "NodeTestnet", "NodeTestnet2", "NodeTestnet3", "NodeTestnet4",
    "Ea", "Ea2", "Ea3", "EaMm", "EaTx",
    "HeavyTestnet", "HeavyMainnet", "Eb", "Ed", "Ee",
    "SoloTestnet", "SoloMainnet", "LockerTestnet", "LockerMainnet",
    "RpcTestnet", "RpcSandbox", "RpcMainnet", "RpcMainnet2",
    "Sa", "Sb", "Sc", "Sd", "WebSandbox", "SoloSandbox",
    "NvTestnet", "NvTestnet2", "NvMainnet", "NvMainnet2", "NvMainnet3",
    "JoinMainnet", "DummyNv",
    "FBinSpot", "FBinSpot2", "FBinSpot3", "FBinSpot4",
    "FBinSpot5", "FBinSpot6", "FBinSpot7", "FBinSpot8",
    "FBinPerp", "FBinPerp2",
    "FOkexSpot", "FOkexSpot2", "FOkexPerp",
    "FHuobiSpot", "FHuobiSpot2", "FHuobiSpot3", "FHuobiSpot4",
    "FHuobiPi", "FHuobiPerp",
    "FCobSpot", "FKraSpot", "FBybitSpot",
    "ScratchDummy", "ScratchCron", "OBinSpot", "FHlPerp",
    "GaHlPerp", "GaHlPerp2", "GaHlPerp3",
    "GbHlPerp", "GbHlPerp2", "GbHlPerp3",
    "GcHlPerp", "GcHlPerp2",
    "GdHlPerp", "GdHlPerp2",
    "GsHlPerp", "EaHlPerp", "EbHlPerp",
]

EXPECTED_RODATA_4671D0_ONES = [
    1, 2, 9, 10, 11, 12, 13, 15, 16, 18, 20, 22, 25, 26, 35, 36, 37, 38
]

# Complete 40-FDE classification of the global_constants CGU (0x1772f80..0x1778ad7, 23,050 B)
CGU_INVENTORY = [
    (0x1772f80, 0x1772f94, "matched_here", "<String as Display>::fmt (f.pad thunk #1)"),
    (0x1772fa0, 0x1773069, "sdallocx_wrapper", "aws_name_path (home_dir -> cham_dir -> format!(\"{cham}/aws_name\"))"),
    (0x1773070, 0x1773fc4, "serde_json_helper", "serde_json AwsName deserializer driver"),
    (0x1773fd0, 0x17740fe, "sdallocx_wrapper", "read_aws_name_fallback (read {cham}/aws_name -> trim -> from_str)"),
    (0x1774100, 0x1774be1, "matched_existing_byte_windows", "AwsName serde visit_str (already in research/byte-windows.json)"),
    (0x1774bf0, 0x1774c56, "matched_here", "LazyLock<StaticConfig> Once::call_once_force closure"),
    (0x1774c60, 0x1774c79, "matched_here", "Visitor::expecting(\"variant identifier\")"),
    (0x1774c80, 0x1774ce6, "matched_here", "LazyLock<StaticConfig> FnOnce::call_once vtable shim"),
    (0x1774cf0, 0x1774dc1, "sdallocx_drop_glue", "drop_in_place::<std::io::Error> (by-ref, jemalloc sdallocx + tzcntq)"),
    (0x1774dd0, 0x1774e37, "sdallocx_drop_glue", "drop_in_place::<serde_json::Error> (jemalloc sdallocx)"),
    (0x1774e40, 0x1774e59, "matched_here", "Visitor::expecting(\"VariantNotFound\")"),
    (0x1774e60, 0x17754f1, "matched_here", "AwsName::fmt (79-variant Display)"),
    (0x1775500, 0x1775dc6, "matched_here", "AwsName::from_str (79-variant parser)"),
    (0x1775dd0, 0x1775ede, "serde_json_helper", "serde_json::from_str::<StaticConfig> entry"),
    (0x1775ee0, 0x1775f46, "serde_json_helper", "serde_json StrRead::parse_whitespace"),
    (0x1775f50, 0x1776292, "serde_json_helper", "serde_json Deserializer::deserialize_struct"),
    (0x17762a0, 0x1776427, "serde_json_helper", "serde_json Deserializer::deserialize_ignored_any"),
    (0x1776430, 0x177667a, "serde_json_helper", "serde_json Deserializer::ignore_value"),
    (0x1776680, 0x1776908, "serde_json_helper", "serde_json Deserializer::ignore_string"),
    (0x1776910, 0x1776c17, "serde_json_helper", "serde_json Deserializer::ignore_number"),
    (0x1776c20, 0x1776c67, "serde_json_helper", "serde_json StrRead::peek"),
    (0x1776c70, 0x1776cbe, "serde_json_helper", "serde_json Error::syntax"),
    (0x1776cc0, 0x1776db2, "serde_json_helper", "serde_json StrRead::parse_str"),
    (0x1776dc0, 0x1776f41, "serde_json_helper", "serde_json StrRead::parse_str_bytes"),
    (0x1776f50, 0x177707a, "serde_json_helper", "serde_json StrRead::parse_escape"),
    (0x1777080, 0x17771a3, "serde_json_helper", "serde_json StrRead::decode_hex_escape"),
    (0x17771b0, 0x1777faf, "serde_json_helper", "StaticConfig serde MapAccess::visit_map"),
    (0x1777fb0, 0x1777fc4, "matched_here", "<String as Display>::fmt (f.pad thunk #2)"),
    (0x1777fd0, 0x177805b, "serde_json_helper", "serde_json MapAccess::next_key_seed"),
    (0x1778060, 0x17780b5, "sdallocx_drop_glue", "drop_in_place::<Box<serde_json::error::ErrorImpl>> (jemalloc sdallocx)"),
    (0x17780c0, 0x1778265, "sdallocx_wrapper", "cham_dir (probe {home}/cham else {home}/hl + create_dir_all)"),
    (0x1778270, 0x17782d7, "matched_here", "cham_dir create_dir_all outlined panic (\"could not create {dir}: {err}\")"),
    (0x17782e0, 0x17783dd, "sdallocx_wrapper", "home_dir (std::env::home_dir -> UTF-8 String, fallback getpwuid_r)"),
    (0x17783e0, 0x177858d, "sdallocx_wrapper", "read_aws_name (read {code_dir}/static_config -> serde_json -> fallback NvTestnet)"),
    (0x1778590, 0x17785a3, "matched_here", "<&str as Display>::fmt thunk"),
    (0x17785b0, 0x17785c9, "matched_here", "Visitor::expecting(\"unit\")"),
    (0x17785d0, 0x17785e9, "matched_existing_stream_f", "Visitor::expecting(\"struct StaticConfig\") (already in RE-015-node115-stream-f-byte-matches)"),
    (0x17785f0, 0x177876f, "sdallocx_wrapper", "StaticConfig::new (home_dir, cham_dir, code_dir, read_aws_name)"),
    (0x1778770, 0x177883e, "sdallocx_drop_glue", "drop_in_place::<std::io::Error> (by-value, jemalloc sdallocx + tzcntq)"),
    (0x1778840, 0x1778ad7, "matched_here", "str::trim (Unicode White_Space trim)"),
]

# 12 brand-new, zero-overlap, 100% relocation-qualified compiled-byte windows
# (symbol_match_tokens, start_va, end_va, label, expecting_string_or_none)
WINDOWS = [
    (("gc_aws_name_from_str",), 0x1775500, 0x1775dc6, "constants AwsName::from_str (0x1775500)", None),
    (("gc_aws_name_fmt",), 0x1774e60, 0x17754f1, "constants AwsName::fmt Display (0x1774e60)", None),
    (("gc_str_trim",), 0x1778840, 0x1778ad7, "constants str::trim Unicode whitespace (0x1778840)", None),
    (("gc_cham_dir_panic",), 0x1778270, 0x17782d7, "constants cham_dir create_dir_all panic (0x1778270)", None),
    (("call_once_force", "closure"), 0x1774bf0, 0x1774c56, "constants LazyLock<StaticConfig> Once::call_once_force (0x1774bf0)", None),
    (("FnOnce", "vtable"), 0x1774c80, 0x1774ce6, "constants LazyLock<StaticConfig> FnOnce::call_once shim (0x1774c80)", None),
    (("gc_expecting_variant_identifier",), 0x1774c60, 0x1774c79, "constants Visitor::expecting variant identifier (0x1774c60)", "variant identifier"),
    (("gc_expecting_variant_not_found",), 0x1774e40, 0x1774e59, "constants Visitor::expecting VariantNotFound (0x1774e40)", "VariantNotFound"),
    (("gc_expecting_unit",), 0x17785b0, 0x17785c9, "constants Visitor::expecting unit (0x17785b0)", "unit"),
    (("gc_disp_string_thunk",), 0x1772f80, 0x1772f94, "constants <String as Display>::fmt thunk #1 (0x1772f80)", None),
    (("gc_disp_string_thunk",), 0x1777fb0, 0x1777fc4, "constants <String as Display>::fmt thunk #2 (0x1777fb0)", None),
    (("gc_disp_str_thunk",), 0x1778590, 0x17785a3, "constants <&str as Display>::fmt thunk (0x1778590)", None),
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
    _exact_list(CGU_INVENTORY, "cgu inventory")
    _exact_pinned(CGU_INVENTORY, "cgu inventory")
    _exact_list(EXPECTED_AWS_NAMES, "expected aws names")
    _exact_pinned(EXPECTED_AWS_NAMES, "expected aws names")
    _exact_str(EXPECTED_BINARY_SHA256, "expected binary sha256")
    _exact_int(EXPECTED_BINARY_SIZE, "expected binary size", 1 << 512, -(1 << 512))
    _exact_list(EXPECTED_RODATA_4671D0_ONES, "expected rodata 4671d0 ones")
    _exact_pinned(EXPECTED_RODATA_4671D0_ONES, "expected rodata 4671d0 ones")
    _exact_path(FDE_TSV, "fde tsv")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO_ROOT, "repo root")
    _exact_path(SOURCE_PATH, "source path")
    _exact_list(WINDOWS, "windows")
    _exact_pinned(WINDOWS, "windows")

def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    if not FDE_TSV.exists():
        return fdes
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                s = int(parts[0], 16) if parts[0].startswith("0x") else int(parts[0])
                e = int(parts[1], 16) if parts[1].startswith("0x") else int(parts[1])
                fdes[s] = e
    return fdes


def compile_object() -> tuple[bytes, str]:
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td) / "constants_gate_closure.o"
        subprocess.run(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=rlib",
                "--crate-name=node115_constants_gate_closure",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "--emit=obj",
                str(SOURCE_PATH),
                "-o",
                str(obj),
            ],
            check=True,
        )
        return obj.read_bytes(), ver


def _make_va_to_off(data: bytes):
    _exact_image_data(data, "data")
    secs = {s["name"]: s for s in sections(data)}
    def va_to_off(va: int) -> int:
        for s in secs.values():
            if s["address"] <= va < s["address"] + s["size"]:
                return s["offset"] + (va - s["address"])
        raise AssertionError(f"VA {hex(va)} not mapped")
    return secs, va_to_off


def _read_rela_relative_map(data: bytes, secs: dict) -> dict[int, int]:
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    rela = secs[".rela.dyn"]
    rel_map: dict[int, int] = {}
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_off, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_off] = r_addend
    return rel_map


def verify_static_anchors(data: bytes) -> dict:
    _exact_image_data(data, "data")
    secs, va_to_off = _make_va_to_off(data)
    rel_map = _read_rela_relative_map(data, secs)

    # 1. aws_name.rs:213:29 panic Location at 0x6411208 + 2 call sites (0x2e12c68, 0x2e12fde)
    loc_va = 0x6411208
    file_ptr = rel_map.get(loc_va)
    if file_ptr is None:
        raise AssertionError("missing .rela.dyn entry for 0x6411208")
    file_len, line_no, col_no = struct.unpack_from("<QII", data, va_to_off(loc_va + 8))
    file_str = data[va_to_off(file_ptr) : va_to_off(file_ptr) + file_len].decode("ascii")
    if (file_str, line_no, col_no) != ("global_constants/src/aws_name.rs", 213, 29):
        raise AssertionError(f"unexpected Location at 0x6411208: {(file_str, line_no, col_no)}")

    not_impl = data[va_to_off(0x481F69) : va_to_off(0x481F69) + 15].decode("ascii")
    if not_impl != "not implemented":
        raise AssertionError(f"unexpected panic string at 0x481f69: {not_impl!r}")

    # cmp byte ptr [r14 + 0xbd5], 0 -> 41 80 be d5 0b 00 00 00
    expected_cmp = bytes.fromhex("4180bed50b000000")
    for site in (0x2E12C68, 0x2E12FDE):
        got = data[va_to_off(site) : va_to_off(site) + len(expected_cmp)]
        if got != expected_cmp:
            raise AssertionError(f"missing Chain::Local cmp at {hex(site)}: {got.hex()}")

    # Verify both panic branches load 0x6411208 via lea rdx, [rip+disp]
    for site in (0x2E13A24, 0x2E13A3F):
        ins = data[va_to_off(site) : va_to_off(site) + 7]
        if ins[:3] != b"\x48\x8d\x15":
            raise AssertionError(f"expected lea rdx,[rip+disp] at {hex(site)}: {ins.hex()}")
        disp = struct.unpack_from("<i", ins, 3)[0]
        if site + 7 + disp != loc_va:
            raise AssertionError(f"lea target mismatch at {hex(site)}: {hex(site + 7 + disp)}")

    # 2. home_dir (0x17782e0) -> GOT 0x64e2410 -> std::env::home_dir (0x5c9abb0)
    call_ins = data[va_to_off(0x17782F4) : va_to_off(0x17782F4) + 6]
    if call_ins[:2] != b"\xff\x15":
        raise AssertionError(f"expected call *got(%rip) at 0x17782f4: {call_ins.hex()}")
    got_slot = 0x17782F4 + 6 + struct.unpack_from("<i", call_ins, 2)[0]
    std_home_va = rel_map.get(got_slot)
    if got_slot != 0x64E2410 or std_home_va != 0x5C9ABB0:
        raise AssertionError(f"unexpected home_dir GOT chain: {hex(got_slot)} -> {std_home_va}")
    # Verify "HOME" (0x454d4f48) literal in 0x5c9abb0..0x5c9ac40 and sysconf(_SC_GETPW_R_SIZE_MAX = 0x46)
    std_home_body = data[va_to_off(0x5C9ABB0) : va_to_off(0x5C9AC40)]
    if b"HOME" not in std_home_body or b"\xbf\x46\x00\x00\x00" not in std_home_body:
        raise AssertionError("std::env::home_dir missing HOME or sysconf(_SC_GETPW_R_SIZE_MAX=0x46)")

    # 3. .rodata 0x4671d0 (79 f64s) and .data.rel.ro 0x63f8788 / 0x6410ce8 (79 AwsName strings)
    f64_vals = struct.unpack_from("<79d", data, va_to_off(0x4671D0))
    ones = [i for i, v in enumerate(f64_vals) if v == 1.0]
    fives = [i for i, v in enumerate(f64_vals) if v == 5.0]
    if ones != EXPECTED_RODATA_4671D0_ONES or len(fives) != 61:
        raise AssertionError(f"unexpected 0x4671d0 f64 table: ones={ones}, fives={len(fives)}")

    for tbl_va in (0x63F8788, 0x6410CE8):
        names = []
        for i in range(79):
            ent = tbl_va + i * 16
            ptr = rel_map.get(ent)
            if ptr is None:
                raise AssertionError(f"missing reloc at {hex(ent)}")
            ln = struct.unpack_from("<Q", data, va_to_off(ent + 8))[0]
            names.append(data[va_to_off(ptr) : va_to_off(ptr) + ln].decode("ascii"))
        if names != EXPECTED_AWS_NAMES:
            raise AssertionError(f"AwsName string table mismatch at {hex(tbl_va)}")

    return {
        "aws_name_213_location": {
            "va": hex(loc_va),
            "file": file_str,
            "line": line_no,
            "col": col_no,
            "panic_message": not_impl,
            "chain_local_cmp_sites": ["0x2e12c68", "0x2e12fde"],
            "panic_load_sites": ["0x2e13a24", "0x2e13a3f"],
        },
        "home_dir_getpwuid_r": {
            "wrapper_va": "0x17782e0",
            "got_slot": hex(got_slot),
            "std_home_dir_va": hex(std_home_va),
            "env_var": "HOME",
            "sysconf_sc_getpw_r_size_max": 0x46,
        },
        "rodata_4671d0": {
            "va": "0x4671d0",
            "entries": 79,
            "ones_indices": ones,
            "fives_count": len(fives),
            "sha256": hashlib.sha256(data[va_to_off(0x4671D0) : va_to_off(0x4671D0) + 79 * 8]).hexdigest(),
        },
        "aws_name_string_tables": {
            "primary_va": "0x63f8788",
            "secondary_va": "0x6410ce8",
            "count": 79,
            "names_sha256": hashlib.sha256("\n".join(EXPECTED_AWS_NAMES).encode("ascii")).hexdigest(),
        },
    }


def build_records(data: bytes) -> dict:
    _exact_image_data(data, "data")
    if len(data) != EXPECTED_BINARY_SIZE:
        raise AssertionError(f"size mismatch: {len(data)}")
    sha = hashlib.sha256(data).hexdigest()
    if sha != EXPECTED_BINARY_SHA256:
        raise AssertionError(f"sha256 mismatch: {sha}")

    _, va_to_off = _make_va_to_off(data)
    fdes = load_fde_map()
    anchors = verify_static_anchors(data)

    # Verify complete 40-FDE CGU inventory (0x1772f80..0x1778ad7) + adjacent Chain::fmt (0x1778c60)
    if fdes:
        actual_cgu = sorted((s, e) for s, e in fdes.items() if 0x1772F80 <= s <= 0x1778AD7)
        expected_cgu = [(s, e) for s, e, _, _ in CGU_INVENTORY]
        if actual_cgu != expected_cgu:
            raise AssertionError(f"CGU FDE inventory mismatch: {len(actual_cgu)} vs {len(expected_cgu)}")
        if fdes.get(0x1778C60) != 0x1778CCA:
            raise AssertionError("adjacent Chain::fmt FDE mismatch at 0x1778c60")

    cgu_rows = []
    cgu_category_counts: dict[str, int] = {}
    cgu_total_bytes = 0
    for s, e, cat, desc in CGU_INVENTORY:
        sz = e - s
        cgu_total_bytes += sz
        cgu_category_counts[cat] = cgu_category_counts.get(cat, 0) + 1
        cgu_rows.append(
            {
                "start": hex(s),
                "end": hex(e),
                "bytes": sz,
                "category": cat,
                "role": desc,
            }
        )

    obj_bytes, rustc_version = compile_object()
    compiled_funcs = list(object_functions(obj_bytes))

    def find_compiled(tokens: tuple[str, ...]):
        for syms, c_bytes, rels in compiled_funcs:
            if any(all(tok in sym for tok in tokens) for sym in syms):
                rel_dicts = [
                    {"offset": r[0], "type": r[1], "addend": r[2], "width": 4}
                    for r in rels
                ]
                return syms[0], c_bytes, rel_dicts
        raise AssertionError(f"compiled symbol not found for {tokens}")

    rows = []
    total_bytes = 0
    total_raw_equal = 0
    total_rel_qual = 0
    seen_starts = set()

    for sym_tokens, start_va, end_va, label, exp_str in WINDOWS:
        if start_va in seen_starts:
            raise AssertionError(f"duplicate start_va {hex(start_va)}")
        seen_starts.add(start_va)
        if fdes and fdes.get(start_va) != end_va:
            raise AssertionError(f"FDE mismatch at {hex(start_va)}: expected {hex(end_va)}, got {fdes.get(start_va)}")

        t_bytes = data[va_to_off(start_va) : va_to_off(end_va)]
        matched_sym, c_bytes, rels = find_compiled(sym_tokens)
        if len(c_bytes) != len(t_bytes):
            raise AssertionError(f"length mismatch for {sym_tokens} at {hex(start_va)}: {len(c_bytes)} vs {len(t_bytes)}")

        if exp_str is not None:
            disp = struct.unpack_from("<i", t_bytes, 14)[0]
            ln = struct.unpack_from("<I", t_bytes, 19)[0]
            str_va = start_va + 18 + disp
            got_str = data[va_to_off(str_va) : va_to_off(str_va) + ln].decode("ascii")
            if got_str != exp_str:
                raise AssertionError(f"expecting string mismatch at {hex(start_va)}: {got_str!r} != {exp_str!r}")

        cmp_res = compare(c_bytes, t_bytes, rels)
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise AssertionError(f"not relocation-qualified for {sym_tokens} at {hex(start_va)}: {cmp_res}")

        sz = end_va - start_va
        total_bytes += sz
        total_raw_equal += cmp_res["raw_equal_bytes"]
        total_rel_qual += 1

        rows.append(
            {
                "component": "constants",
                "symbol": matched_sym,
                "start": hex(start_va),
                "end": hex(end_va),
                "bytes": sz,
                "label": label,
                "expecting_string": exp_str,
                "target_body_sha256": hashlib.sha256(t_bytes).hexdigest(),
                "compiled_body_sha256": hashlib.sha256(c_bytes).hexdigest(),
                "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                "relocation_bytes": cmp_res["relocation_bytes"],
                "relocation_qualified": True,
                "relocations": rels,
            }
        )

    return {
        "work_item": "RE-015-node115-constants-gate-closure",
        "target_path": "artifacts/node/115/hl-node",
        "target_sha256": sha,
        "rustc_version": rustc_version,
        "rustc_flags": [
            "--edition=2021",
            "--crate-type=rlib",
            "-C",
            "opt-level=3",
            "-C",
            "overflow-checks=yes",
        ],
        "source_sha256": hashlib.sha256(SOURCE_PATH.read_bytes()).hexdigest(),
        "summary": {
            "cgu_total_fdes": len(cgu_rows),
            "cgu_total_bytes": cgu_total_bytes,
            "cgu_category_counts": cgu_category_counts,
            "windows": len(rows),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw_equal,
            "relocation_qualified_windows": total_rel_qual,
        },
        "static_anchors": anchors,
        "cgu_inventory": cgu_rows,
        "windows": rows,
    }


def verify_records(records: dict, data: bytes, rebuild: bool = True) -> None:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    _exact_bool(rebuild, "rebuild")
    if records.get("target_sha256") != EXPECTED_BINARY_SHA256:
        raise AssertionError("target_sha256 mismatch in records")
    if len(data) != EXPECTED_BINARY_SIZE or hashlib.sha256(data).hexdigest() != EXPECTED_BINARY_SHA256:
        raise AssertionError("binary authentication failed")
    anchors = verify_static_anchors(data)
    if records.get("static_anchors") != anchors:
        raise AssertionError("static_anchors mismatch in records")
    if rebuild:
        fresh = build_records(data)
        if fresh["windows"] != records["windows"]:
            raise AssertionError("rebuilt windows differ from committed records.json")
        if fresh["cgu_inventory"] != records["cgu_inventory"]:
            raise AssertionError("rebuilt cgu_inventory differs from committed records.json")
        if fresh["summary"] != records["summary"]:
            raise AssertionError("rebuilt summary differs from committed records.json")
    else:
        _, va_to_off = _make_va_to_off(data)
        for row in records["windows"]:
            s = int(row["start"], 16)
            e = int(row["end"], 16)
            t_bytes = data[va_to_off(s) : va_to_off(e)]
            if hashlib.sha256(t_bytes).hexdigest() != row["target_body_sha256"]:
                raise AssertionError(f"body sha mismatch at {row['start']}")
            if row["expecting_string"] is not None:
                disp = struct.unpack_from("<i", t_bytes, 14)[0]
                ln = struct.unpack_from("<I", t_bytes, 19)[0]
                str_va = s + 18 + disp
                got = data[va_to_off(str_va) : va_to_off(str_va) + ln].decode("ascii")
                if got != row["expecting_string"]:
                    raise AssertionError(f"expecting string mismatch at {row['start']}")


def run_negative_controls(records: dict, data: bytes) -> int:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    rejected = 0

    # 1. Tampered target_sha256
    bad1 = copy.deepcopy(records)
    bad1["target_sha256"] = "0" * 64
    try:
        verify_records(bad1, data, rebuild=False)
    except AssertionError:
        rejected += 1

    # 2. Tampered target_body_sha256 on AwsName::from_str (0x1775500)
    bad2 = copy.deepcopy(records)
    bad2["windows"][0]["target_body_sha256"] = "f" * 64
    try:
        verify_records(bad2, data, rebuild=False)
    except AssertionError:
        rejected += 1

    # 3. Tampered aws_name.rs:213:29 line number in static_anchors
    bad3 = copy.deepcopy(records)
    bad3["static_anchors"]["aws_name_213_location"]["line"] = 999
    try:
        verify_records(bad3, data, rebuild=False)
    except AssertionError:
        rejected += 1

    # 4. Tampered expecting_string on Visitor::expecting window
    bad4 = copy.deepcopy(records)
    bad4["windows"][6]["expecting_string"] = "wrong identifier"
    try:
        verify_records(bad4, data, rebuild=False)
    except AssertionError:
        rejected += 1

    return rejected


def main() -> int:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    data = BINARY_PATH.read_bytes()
    if args.generate:
        recs = build_records(data)
        RECORDS_PATH.write_text(json.dumps(recs, indent=2) + "\n", encoding="utf-8")
        s = recs["summary"]
        print(
            f"Generated {s['windows']} windows ({s['total_bytes']} B, "
            f"{s['raw_equal_bytes']} raw-equal, {s['relocation_qualified_windows']}/{s['windows']} rel-qual; "
            f"CGU inventory {s['cgu_total_fdes']} FDEs / {s['cgu_total_bytes']} B)"
        )
        return 0

    recs = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    verify_records(recs, data, rebuild=True)
    if args.self_test:
        rej = run_negative_controls(recs, data)
        if rej != 4:
            raise AssertionError(f"expected 4 rejected negative controls, got {rej}")
        s = recs["summary"]
        print(
            f"SELF-TEST OK: {s['windows']}/{s['windows']} relocation-qualified, "
            f"{s['total_bytes']} B ({s['raw_equal_bytes']} raw-equal), "
            f"{s['cgu_total_fdes']} CGU FDEs classified, 4/4 negative controls rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
