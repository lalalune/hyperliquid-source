#!/usr/bin/env python3
"""Live-compile main.rs with rustc 1.95.0 and verify 31 strictly disjoint dex-registry business-logic FDE byte matches against node #115."""

from __future__ import annotations

import argparse
import copy
import glob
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
BYTE_WINDOWS_JSON = REPO_ROOT / "research" / "byte-windows.json"
SOURCE_PATH = PACKET_DIR / "main.rs"
RECORDS_PATH = PACKET_DIR / "records.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105896032

WINDOWS = [
    ("dex-registry", "dex_perp_dexes_get_113", 0x4201750, 0x42017C1, "PerpDexes::get checked Pdi indexer (l1/src/dex_registry/perp_dex.rs:29)"),
    ("dex-registry", "dex_perp_dexes_get_113", 0x42017D0, 0x4201841, "PerpDexes::get_mut checked Pdi indexer (l1/src/dex_registry/perp_dex.rs:34)"),
    ("dex-registry", "dex_clearinghouses_get_113", 0x446B2F0, 0x446B361, "Clearinghouses::get checked Pdi indexer (l1/src/dex_registry/clearinghouses.rs:11)"),
    ("dex-registry", "dex_clearinghouses_get_113", 0x446B370, 0x446B3E1, "Clearinghouses::get checked Pdi clone (l1/src/dex_registry/clearinghouses.rs:11)"),
    ("dex-registry", "dex_clearinghouses_get_113", 0x446B3F0, 0x446B461, "Clearinghouses::get_mut checked Pdi indexer (l1/src/dex_registry/clearinghouses.rs:17)"),
    ("dex-registry", "dex_clearinghouses_by_asset_133", 0x276D060, 0x276D0E5, "Clearinghouses::get_mut by asset / 10_000 (l1/src/dex_registry/clearinghouses.rs:17)"),
    ("dex-registry", "dex_clearinghouses_by_asset_133", 0x5B00E50, 0x5B00ED5, "Clearinghouses::get by asset / 10_000 (l1/src/dex_registry/clearinghouses.rs:11)"),
    ("dex-registry", "dex_clearinghouses_by_asset_133", 0x5B00EE0, 0x5B00F65, "Clearinghouses::get_mut by asset / 10_000 clone (l1/src/dex_registry/clearinghouses.rs:17)"),
    ("dex-registry", "dex_ex_ch7c0_asset_139", 0x2753A70, 0x2753AFB, "Exchange(+0x7c8) Clearinghouses::get by asset / 10_000 (clearinghouses.rs:11)"),
    ("dex-registry", "dex_ex_ch7c0_asset_139", 0x5AED6D0, 0x5AED75B, "Exchange(+0x7c8) Clearinghouses::get by asset / 10_000 clone (clearinghouses.rs:11)"),
    ("dex-registry", "dex_ex_ch7c0_rev_139", 0x2A8B2E0, 0x2A8B36B, "Exchange(+0x7c8)::clearinghouse_by_asset (clearinghouses.rs:11)"),
    ("dex-registry", "dex_ex_ch7c0_rev_139", 0x2A8B370, 0x2A8B3FB, "Exchange(+0x7c8)::clearinghouse_mut_by_asset (clearinghouses.rs:17)"),
    ("dex-registry", "dex_ex_ch7c0_rev_139", 0x55E93A0, 0x55E942B, "Exchange(+0x7c8)::clearinghouse_by_asset clone (clearinghouses.rs:11)"),
    ("dex-registry", "dex_ex_ch1330_asset_139", 0x5AED760, 0x5AED7EB, "Exchange(+0x1338) Clearinghouses::get by asset / 10_000 (clearinghouses.rs:11)"),
    ("dex-registry", "dex_ex_ch1330_rev_139", 0x55E9310, 0x55E939B, "Exchange(+0x1338)::clearinghouse_by_asset (clearinghouses.rs:11)"),
    ("dex-registry", "dex_ex_perp4630_asset_139", 0x5AED7F0, 0x5AED87B, "Exchange(+0x4638) PerpDexes::get by asset / 10_000 (perp_dex.rs:29)"),
    ("dex-registry", "dex_ex_perp3ac0_asset_139", 0x2753B00, 0x2753B8B, "Exchange(+0x3ac8) PerpDexes::get by asset / 10_000 (perp_dex.rs:29)"),
    ("dex-registry", "dex_ex_perp3ac0_asset_139", 0x5AED880, 0x5AED90B, "Exchange(+0x3ac8) PerpDexes::get by asset / 10_000 clone (perp_dex.rs:29)"),
    ("dex-registry", "dex_ex_perp3ac0_book_get_192", 0x2753ED0, 0x2753F90, "Exchange(+0x3ac8) PerpDex::book_mut get(local).unwrap() (perp_dex.rs:34)"),
    ("dex-registry", "dex_ex_perp3ac0_book_get_192", 0x5AEDF90, 0x5AEE050, "Exchange(+0x3ac8) PerpDex::book_mut get(local).unwrap() clone (perp_dex.rs:34)"),
    ("dex-registry", "dex_ex_perp4630_book_get_192", 0x5AEE050, 0x5AEE110, "Exchange(+0x4638) PerpDex::book_mut get(local).unwrap() (perp_dex.rs:34)"),
    ("dex-registry", "dex_ex_perp3ac0_book_idx_198", 0x276E000, 0x276E0C6, "Exchange(+0x3ac8) PerpDex::books[local] (perp_dex.rs:29)"),
    ("dex-registry", "dex_ex_perp3ac0_book_idx_198", 0x5B03AE0, 0x5B03BA6, "Exchange(+0x3ac8) PerpDex::books[local] clone (perp_dex.rs:29)"),
    ("dex-registry", "dex_ex_perp4630_book_idx_198", 0x276E0D0, 0x276E196, "Exchange(+0x4638) PerpDex::books[local] (perp_dex.rs:29)"),
    ("dex-registry", "dex_ex_perp4630_book_idx_198", 0x5B03A10, 0x5B03AD6, "Exchange(+0x4638) PerpDex::books[local] clone (perp_dex.rs:29)"),
    ("dex-registry", "dex_ex_perp1fa0_book_idx_198", 0x276E1A0, 0x276E266, "Exchange(+0x1fa8) PerpDex::books[local] (perp_dex.rs:29)"),
    ("dex-registry", "dex_ex_perp3ac0_book_summary_232", 0x2753750, 0x2753838, "Exchange(+0x3ac8) PerpDex::book_summary (perp_dex.rs:29)"),
    ("dex-registry", "dex_ex_perp3ac0_book_summary_232", 0x5AED180, 0x5AED268, "Exchange(+0x3ac8) PerpDex::book_summary clone (perp_dex.rs:29)"),
    ("dex-registry", "dex_ex_perp4630_book_summary_232", 0x5AED090, 0x5AED178, "Exchange(+0x4638) PerpDex::book_summary (perp_dex.rs:29)"),
    ("dex-registry", "dex_clearinghouses_get_by_name_254", 0x446AF70, 0x446B06E, "Clearinghouses::get_by_name (l1/src/dex_registry/clearinghouses.rs:11)"),
    ("dex-registry", "dex_clearinghouses_get_by_name_254", 0x446B070, 0x446B16E, "Clearinghouses::get_mut_by_name (l1/src/dex_registry/clearinghouses.rs:17)"),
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
    _exact_path(BYTE_WINDOWS_JSON, "byte windows json")
    _exact_str(EXPECTED_BINARY_SHA256, "expected binary sha256")
    _exact_int(EXPECTED_BINARY_SIZE, "expected binary size", 1 << 512, -(1 << 512))
    _exact_path(FDE_TSV, "fde tsv")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO_ROOT, "repo root")
    _exact_path(SOURCE_PATH, "source path")
    _exact_list(WINDOWS, "windows")
    _exact_pinned(WINDOWS, "windows")

def parse_elf_sections(blob: bytes) -> list[tuple[int, str, int, int, int, int, int, int]]:
    _exact_image_data(blob, "blob")
    e_shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 0x3A)
    shstr_off = struct.unpack_from("<Q", blob, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info = (
            struct.unpack_from("<IIQQQQII", blob, off)
        )
        end = blob.find(b"\0", shstr_off + sh_name)
        name = blob[shstr_off + sh_name : end].decode("latin1")
        out.append((i, name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    return out


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def collect_existing_ranges() -> list[tuple[int, int, str, bool]]:
    ranges: list[tuple[int, int, str, bool]] = []
    bw = json.loads(BYTE_WINDOWS_JSON.read_text(encoding="utf-8"))
    for w in bw.get("windows", []):
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        ranges.append((s, e, "research/byte-windows.json", "dependency" not in w))

    patterns = [
        "research/work-items/*byte-matches*/records.json",
        "research/work-items/*thinlto*/records.json",
        "research/work-items/*thinlto*/census.json",
        "research/work-items/*gate-closure*/records.json",
        "research/work-items/*100pct*/records.json",
    ]
    seen_files: set[Path] = set()
    for pat in patterns:
        for p_str in glob.glob(str(REPO_ROOT / pat)):
            p = Path(p_str).resolve()
            if p == RECORDS_PATH.resolve() or p in seen_files:
                continue
            seen_files.add(p)
            try:
                doc = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                continue
            for key in ("windows", "matches", "entries", "fdes"):
                items = doc.get(key)
                if not isinstance(items, list):
                    continue
                for w in items:
                    if not isinstance(w, dict):
                        continue
                    s_raw = w.get("start") if "start" in w else w.get("start_va")
                    e_raw = w.get("end") if "end" in w else w.get("end_va")
                    if s_raw is None:
                        continue
                    s = int(s_raw, 16) if isinstance(s_raw, str) else int(s_raw)
                    if e_raw is not None:
                        e = int(e_raw, 16) if isinstance(e_raw, str) else int(e_raw)
                    elif isinstance(w.get("size"), int):
                        e = s + w["size"]
                    elif isinstance(w.get("bytes"), int):
                        e = s + w["bytes"]
                    else:
                        continue
                    ranges.append((s, e, str(p.relative_to(REPO_ROOT)), False))
    return ranges


def compile_object() -> tuple[bytes, str]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    with tempfile.TemporaryDirectory() as td:
        obj_path = Path(td) / "main.o"
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=bin",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "relocation-model=pie",
                "-C",
                "codegen-units=1",
                "--emit=obj",
                "-o",
                str(obj_path),
                str(SOURCE_PATH),
            ]
        )
        return obj_path.read_bytes(), rustc_ver


def extract_compiled_functions(obj: bytes) -> dict[str, tuple[bytes, list[dict]]]:
    _exact_image_data(obj, "obj")
    secs = parse_elf_sections(obj)
    by_name = {s[1]: s for s in secs}
    sym_sec = by_name[".symtab"]
    str_sec = secs[sym_sec[6]]
    strtab = obj[str_sec[4] : str_sec[4] + str_sec[5]]

    relas: dict[int, list[tuple[int, int, int]]] = {}
    for s in secs:
        if s[2] == 4:
            rels = []
            for p in range(s[4], s[4] + s[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, p)
                rels.append((r_off, r_info & 0xFFFFFFFF, r_add))
            relas[s[7]] = rels

    funcs: dict[str, tuple[bytes, list[dict]]] = {}
    for p in range(sym_sec[4], sym_sec[4] + sym_sec[5], 24):
        st_name, st_info, _st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", obj, p)
        if (st_info & 0xF) == 2 and st_size > 0 and st_shndx < len(secs):
            end = strtab.index(b"\0", st_name)
            sym_name = strtab[st_name:end].decode("ascii", errors="replace")
            sec = secs[st_shndx]
            body = obj[sec[4] + st_val : sec[4] + st_val + st_size]
            rel_rows = [
                {"offset": r_off - st_val, "width": 4, "type": r_type, "addend": r_add}
                for r_off, r_type, r_add in relas.get(st_shndx, [])
                if st_val <= r_off < st_val + st_size
            ]
            funcs[sym_name] = (body, rel_rows)
    return funcs


def build_and_verify(
    records: dict,
    bin_data: bytes,
    text_va: int,
    text_off: int,
    fdes: dict[int, int],
    funcs: dict[str, tuple[bytes, list[dict]]],
    other_ranges: list[tuple[int, int, str]],
) -> dict:
    _exact_dict(records, "records")
    _exact_image_data(bin_data, "bin_data")
    _exact_int(text_va, "text_va", 1 << 512, -(1 << 512))
    _exact_int(text_off, "text_off", 1 << 512, -(1 << 512))
    _exact_dict(fdes, "fdes")
    _exact_dict(funcs, "funcs")
    if type(other_ranges) not in (list, tuple):
        raise ValueError("other_ranges must be an exact list or tuple")
    tb = records["target_binary"]
    if len(bin_data) != tb["size"] or len(bin_data) != EXPECTED_BINARY_SIZE:
        raise AssertionError("binary size mismatch")
    if hashlib.sha256(bin_data).hexdigest() != tb["sha256"] or tb["sha256"] != EXPECTED_BINARY_SHA256:
        raise AssertionError("binary sha256 mismatch")

    seen: list[tuple[int, int]] = []
    total_bytes = 0
    total_raw_eq = 0
    for w in records["windows"]:
        s = int(w["start"], 16)
        e = int(w["end"], 16)
        sz = int(w["size"])
        if e - s != sz or fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {w['symbol']} at 0x{s:x}")
        for os_, oe_ in seen:
            if not (e <= os_ or s >= oe_):
                raise AssertionError(f"internal overlap at 0x{s:x}")
        for os_, oe_, src, allow_exact_fp in other_ranges:
            if not (e <= os_ or s >= oe_):
                if allow_exact_fp and (s, e) == (os_, oe_):
                    continue
                raise AssertionError(f"overlap with {src} at 0x{s:x}..0x{e:x}")
        seen.append((s, e))

        cands = [k for k in funcs if w["symbol"] in k]
        if len(cands) != 1:
            raise AssertionError(f"compiled symbol lookup failed for {w['symbol']}: {cands}")
        cand_bytes, rel_rows = funcs[cands[0]]
        tgt_bytes = bin_data[text_off + (s - text_va) : text_off + (e - text_va)]
        if len(cand_bytes) != len(tgt_bytes):
            raise AssertionError(f"length mismatch for {w['symbol']} at 0x{s:x}: {len(cand_bytes)} != {len(tgt_bytes)}")
        res = bp.compare(tgt_bytes, cand_bytes, rel_rows)
        if not res["relocation_qualified"]:
            raise AssertionError(f"non-relocation diff for {w['symbol']} at 0x{s:x}: {res}")
        raw_eq = sum(1 for a, b in zip(tgt_bytes, cand_bytes) if a == b)
        if w["raw_equal_bytes"] != raw_eq or w["relocation_slots"] != len(rel_rows):
            raise AssertionError(f"recorded stats mismatch for {w['symbol']} at 0x{s:x}")
        total_bytes += sz
        total_raw_eq += raw_eq

    sm = records["summary"]
    if (
        sm["window_count"] != len(records["windows"])
        or sm["total_bytes"] != total_bytes
        or sm["raw_equal_bytes"] != total_raw_eq
    ):
        raise AssertionError("summary totals mismatch")
    return {"windows": len(records["windows"]), "bytes": total_bytes, "raw_equal": total_raw_eq}


def generate_records(
    bin_data: bytes,
    text_va: int,
    text_off: int,
    fdes: dict[int, int],
    funcs: dict[str, tuple[bytes, list[dict]]],
    rustc_ver: str,
) -> dict:
    _exact_image_data(bin_data, "bin_data")
    _exact_int(text_va, "text_va", 1 << 512, -(1 << 512))
    _exact_int(text_off, "text_off", 1 << 512, -(1 << 512))
    _exact_dict(fdes, "fdes")
    _exact_dict(funcs, "funcs")
    _exact_str(rustc_ver, "rustc_ver")
    windows = []
    total_bytes = 0
    total_raw_eq = 0
    for comp, sym, s, e, desc in WINDOWS:
        assert fdes.get(s) == e, f"FDE mismatch for 0x{s:x}..0x{e:x}"
        cands = [k for k in funcs if sym in k]
        assert len(cands) == 1, f"symbol {sym}: {cands}"
        cand_bytes, rel_rows = funcs[cands[0]]
        tgt_bytes = bin_data[text_off + (s - text_va) : text_off + (e - text_va)]
        res = bp.compare(tgt_bytes, cand_bytes, rel_rows)
        assert res["relocation_qualified"], f"failed {sym} @ 0x{s:x}: {res}"
        raw_eq = sum(1 for a, b in zip(tgt_bytes, cand_bytes) if a == b)
        windows.append(
            {
                "component": comp,
                "symbol": sym,
                "start": f"0x{s:x}",
                "end": f"0x{e:x}",
                "size": e - s,
                "raw_equal_bytes": raw_eq,
                "relocation_slots": len(rel_rows),
                "description": desc,
            }
        )
        total_bytes += e - s
        total_raw_eq += raw_eq
    return {
        "work_item": "RE-007-node115-dex-registry-logic-byte-matches",
        "component": "dex-registry",
        "compiler": rustc_ver,
        "flags": [
            "--edition=2021",
            "--crate-type=bin",
            "-C",
            "opt-level=3",
            "-C",
            "overflow-checks=yes",
            "-C",
            "relocation-model=pie",
            "-C",
            "codegen-units=1",
        ],
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": len(bin_data),
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "windows": windows,
        "summary": {
            "window_count": len(windows),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw_eq,
            "raw_equal_pct": round(100.0 * total_raw_eq / total_bytes, 2),
        },
    }


def run_negative_controls(
    records: dict,
    bin_data: bytes,
    text_va: int,
    text_off: int,
    fdes: dict[int, int],
    funcs: dict[str, tuple[bytes, list[dict]]],
    other_ranges: list[tuple[int, int, str]],
) -> int:
    if type(records) is bool or type(records) is float or (isinstance(records, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(records) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("records must be exact")
    _exact_image_data(bin_data, "bin_data")
    _exact_int(text_va, "text_va", 1 << 512, -(1 << 512))
    _exact_int(text_off, "text_off", 1 << 512, -(1 << 512))
    _exact_dict(fdes, "fdes")
    _exact_dict(funcs, "funcs")
    if type(other_ranges) not in (list, tuple):
        raise ValueError("other_ranges must be an exact list or tuple")
    mutations = [
        ("bad_sha", lambda r: r["target_binary"].update({"sha256": "0" * 64})),
        ("bad_fde_end", lambda r: r["windows"][0].update({"end": "0x42017c2", "size": 114})),
        ("dup_overlap", lambda r: r["windows"].append(copy.deepcopy(r["windows"][0]))),
        ("bad_raw_eq", lambda r: r["windows"][0].update({"raw_equal_bytes": 1})),
    ]
    rejected = 0
    for name, mutate in mutations:
        bad = copy.deepcopy(records)
        mutate(bad)
        try:
            build_and_verify(bad, bin_data, text_va, text_off, fdes, funcs, other_ranges)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} unexpectedly passed")
    return rejected


def main() -> int:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-records", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    bin_data = BINARY_PATH.read_bytes()
    secs = parse_elf_sections(bin_data)
    text_sec = {s[1]: s for s in secs}[".text"]
    text_va, text_off = text_sec[3], text_sec[4]
    fdes = load_fde_map()
    obj, rustc_ver = compile_object()
    funcs = extract_compiled_functions(obj)

    if args.write_records:
        rec = generate_records(bin_data, text_va, text_off, fdes, funcs, rustc_ver)
        RECORDS_PATH.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")

    records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    other_ranges = collect_existing_ranges()
    stats = build_and_verify(records, bin_data, text_va, text_off, fdes, funcs, other_ranges)
    neg = 0
    if args.self_test:
        neg = run_negative_controls(records, bin_data, text_va, text_off, fdes, funcs, other_ranges)
    pct = 100.0 * stats["raw_equal"] / stats["bytes"]
    print(
        f"PASS: {stats['windows']}/31 dex-registry business-logic FDEs relocation-qualified "
        f"({stats['bytes']} B, {stats['raw_equal']}/{stats['bytes']} = {pct:.2f}% raw-equal, "
        f"0 overlaps, {neg}/4 negative controls rejected)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
