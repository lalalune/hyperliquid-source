#!/usr/bin/env python3
"""Compile harness/ (locked offline tikv-jemallocator ThinLTO) with rustc +1.95.0 and verify
69 strictly disjoint pure first-party Display::fmt + FieldVisitor::{visit_str,visit_bytes}
FDE byte matches against node #115 via tools/byte_progress.py::compare."""

from __future__ import annotations

import argparse
import bisect
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent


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
    _exact_path(BODIES_PATH, "bodies path")
    _exact_path(BYTE_WINDOWS_JSON, "byte windows json")
    _exact_int(DATA_REL_RO_OFF, "data rel ro off", 1 << 512, -(1 << 512))
    _exact_int(DATA_REL_RO_SZ, "data rel ro sz", 1 << 512, -(1 << 512))
    _exact_int(DATA_REL_RO_VA, "data rel ro va", 1 << 512, -(1 << 512))
    _exact_str(EXPECTED_BINARY_SHA256, "expected binary sha256")
    _exact_int(EXPECTED_BINARY_SIZE, "expected binary size", 1 << 512, -(1 << 512))
    _exact_path(FDE_TSV, "fde tsv")
    _exact_path(HARNESS_DIR, "harness dir")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(REPO_ROOT, "repo root")
    _exact_int(RODATA_OFF, "rodata off", 1 << 512, -(1 << 512))
    _exact_int(RODATA_SZ, "rodata sz", 1 << 512, -(1 << 512))
    _exact_int(RODATA_VA, "rodata va", 1 << 512, -(1 << 512))
    _exact_tuple(SIBLING_PACKET_TAGS, "sibling packet tags")
    _exact_pinned(SIBLING_PACKET_TAGS, "sibling packet tags")
    _exact_list(TARGET_WINDOWS, "target windows")
    _exact_pinned(TARGET_WINDOWS, "target windows")
    _exact_int(TEXT_OFF, "text off", 1 << 512, -(1 << 512))
    _exact_int(TEXT_VA, "text va", 1 << 512, -(1 << 512))
    _exact_path(WINDOWS_PATH, "windows path")
    _exact_path(WORK_ITEMS_DIR, "work items dir")

def _find_repo_root(start: Path) -> Path:
    _exact_path(start, "start")
    for p in (start, *start.parents):
        if (p / "tools" / "byte_progress.py").is_file() and (p / "artifacts" / "node" / "115" / "hl-node").is_file():
            return p
    raise RuntimeError(f"unable to locate hyperliquid-source repo root from {start}")


REPO_ROOT = _find_repo_root(PACKET_DIR)
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402

BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_JSON = REPO_ROOT / "research" / "byte-windows.json"
WORK_ITEMS_DIR = REPO_ROOT / "research" / "work-items"
HARNESS_DIR = PACKET_DIR / "harness"
WINDOWS_PATH = PACKET_DIR / "windows.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032
TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
RODATA_VA = 0x430400
RODATA_OFF = 0x430400
RODATA_SZ = 0x76E640
DATA_REL_RO_VA = 0x63F3C20
DATA_REL_RO_OFF = 0x63F1C20
DATA_REL_RO_SZ = 0xEB628

SIBLING_PACKET_TAGS = (
    "byte-match",
    "thinlto",
    "census",
    "consolidation",
    "100pct",
    "gate-closure",
    "identity",
    "compiled",
)

# [component, kind, label, start_va, size, anchor_str, sym_hint]
TARGET_WINDOWS: list[list] = [
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (JSON, code)",
    37497056,
    156,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (RMP, code)",
    37497216,
    182,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "transport",
    "field_visitor_bytes",
    "NodeIp::visit_bytes (RMP, Ip)",
    40322528,
    170,
    "Ip",
    "fp_debug_w2_harness"
  ],
  [
    "transport",
    "field_visitor_str",
    "NodeIp::visit_str (RMP, Ip)",
    40322704,
    47,
    "Ip",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "ReadPrecompileResult::visit_bytes (RMP, Ok,OutOfGas,Error,UnexpectedError)",
    40446032,
    452,
    "Ok",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "ScheduleCancelAction::visit_bytes (JSON, time)",
    42502432,
    156,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "ScheduleCancelAction::visit_bytes (RMP, time)",
    42502592,
    182,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_str",
    "ScheduleCancelAction::visit_str (RMP, time)",
    42502784,
    48,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (JSON, code)",
    42514144,
    156,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (RMP, code)",
    42514304,
    182,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetDisplayNameAction::visit_bytes (JSON, name)",
    42514496,
    156,
    "name",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetDisplayNameAction::visit_bytes (RMP, name)",
    42514656,
    182,
    "name",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "SignedActionEnvelope::visit_bytes (RMP, action)",
    42531248,
    194,
    "action",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "SignedActionEnvelope::visit_bytes (JSON, action)",
    42531456,
    168,
    "action",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "OrderGroupingField::visit_bytes (RMP, g)",
    42535504,
    164,
    "g",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "OrderGroupingField::visit_bytes (JSON, g)",
    42535680,
    138,
    "g",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "CancelAssetField::visit_bytes (RMP, a)",
    42535824,
    164,
    "a",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "CancelAssetField::visit_bytes (JSON, a)",
    42536000,
    138,
    "a",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_bytes",
    "ActionNonceField::visit_bytes (RMP, nonce)",
    42539280,
    188,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_bytes",
    "ActionNonceField::visit_bytes (JSON, nonce)",
    42539472,
    162,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_str",
    "ActionNonceField::visit_str (RMP, nonce)",
    42539648,
    58,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "EvmRawTxDataField::visit_bytes (JSON, data)",
    43636080,
    156,
    "data",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "EvmRawTxDataField::visit_bytes (RMP, data)",
    43636240,
    182,
    "data",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_bytes",
    "WeiField::visit_bytes (JSON, wei)",
    43636560,
    150,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_bytes",
    "WeiField::visit_bytes (RMP, wei)",
    43636720,
    176,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_str",
    "WeiField::visit_str (RMP, wei)",
    43636944,
    60,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "transport",
    "field_visitor_bytes",
    "NodeIp::visit_bytes (RMP, Ip)",
    69193856,
    170,
    "Ip",
    "fp_debug_w2_harness"
  ],
  [
    "transport",
    "field_visitor_str",
    "NodeIp::visit_str (RMP, Ip)",
    69194032,
    47,
    "Ip",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "SignedActionEnvelope::visit_bytes (JSON, action)",
    69206192,
    168,
    "action",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "SignedActionEnvelope::visit_bytes (RMP, action)",
    69206368,
    194,
    "action",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "TxTypeWire::visit_bytes (RMP, Legacy,Eip2930,Eip1559,Eip4844)",
    71587568,
    419,
    "Legacy",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "EvmRawTxDataField::visit_bytes (JSON, data)",
    71646544,
    156,
    "data",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "EvmRawTxDataField::visit_bytes (RMP, data)",
    71646704,
    182,
    "data",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (RMP, code)",
    71654672,
    182,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (JSON, code)",
    71654864,
    156,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "ScheduleCancelAction::visit_bytes (RMP, time)",
    71680592,
    182,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "ScheduleCancelAction::visit_bytes (JSON, time)",
    71680784,
    156,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_str",
    "ScheduleCancelAction::visit_str (RMP, time)",
    71680944,
    48,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_bytes",
    "WeiField::visit_bytes (RMP, wei)",
    73972784,
    176,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_bytes",
    "WeiField::visit_bytes (JSON, wei)",
    73972960,
    150,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_str",
    "WeiField::visit_str (RMP, wei)",
    73973168,
    60,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (JSON, code)",
    74013248,
    156,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (RMP, code)",
    74013408,
    182,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetDisplayNameAction::visit_bytes (JSON, name)",
    74013632,
    156,
    "name",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetDisplayNameAction::visit_bytes (RMP, name)",
    74013792,
    182,
    "name",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "OrderGroupingField::visit_bytes (RMP, g)",
    74028080,
    164,
    "g",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "OrderGroupingField::visit_bytes (JSON, g)",
    74028256,
    138,
    "g",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "CancelAssetField::visit_bytes (RMP, a)",
    74028400,
    164,
    "a",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "CancelAssetField::visit_bytes (JSON, a)",
    74028576,
    138,
    "a",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_bytes",
    "ActionNonceField::visit_bytes (JSON, nonce)",
    74031328,
    162,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_bytes",
    "ActionNonceField::visit_bytes (RMP, nonce)",
    74031504,
    188,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_str",
    "ActionNonceField::visit_str (RMP, nonce)",
    74031744,
    58,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "EvmRawTxDataField::visit_bytes (RMP, data)",
    82870416,
    182,
    "data",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_bytes",
    "ActionNonceField::visit_bytes (RMP, nonce)",
    84650096,
    188,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "l1-shared",
    "field_visitor_str",
    "ActionNonceField::visit_str (RMP, nonce)",
    84650288,
    58,
    "nonce",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_bytes",
    "WeiField::visit_bytes (RMP, wei)",
    87376336,
    176,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "assets",
    "field_visitor_str",
    "WeiField::visit_str (RMP, wei)",
    87376512,
    60,
    "wei",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetReferrerAction::visit_bytes (RMP, code)",
    87396352,
    182,
    "code",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "ScheduleCancelAction::visit_bytes (RMP, time)",
    87403504,
    182,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_str",
    "ScheduleCancelAction::visit_str (RMP, time)",
    87403696,
    48,
    "time",
    "fp_debug_w2_harness"
  ],
  [
    "action-dispatch",
    "field_visitor_bytes",
    "SetDisplayNameAction::visit_bytes (RMP, name)",
    87407152,
    182,
    "name",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "OrderGroupingField::visit_bytes (RMP, g)",
    87418032,
    164,
    "g",
    "fp_debug_w2_harness"
  ],
  [
    "orderbook",
    "field_visitor_bytes",
    "CancelAssetField::visit_bytes (RMP, a)",
    87418208,
    164,
    "a",
    "fp_debug_w2_harness"
  ],
  [
    "action-wire",
    "field_visitor_bytes",
    "SignedActionEnvelope::visit_bytes (RMP, action)",
    93176736,
    194,
    "action",
    "fp_debug_w2_harness"
  ],
  [
    "transport",
    "field_visitor_bytes",
    "NodeIp::visit_bytes (RMP, Ip)",
    94356128,
    170,
    "Ip",
    "fp_debug_w2_harness"
  ],
  [
    "transport",
    "field_visitor_str",
    "NodeIp::visit_str (RMP, Ip)",
    94356304,
    47,
    "Ip",
    "fp_debug_w2_harness"
  ],
  [
    "node-runtime",
    "display_fmt",
    "<VisorKind as Display>::fmt",
    95072400,
    50,
    "publisher-visor",
    "VisorKind"
  ],
  [
    "evm",
    "field_visitor_bytes",
    "TxTypeWire::visit_bytes (RMP, Legacy,Eip2930,Eip1559,Eip4844)",
    95305232,
    419,
    "Legacy",
    "fp_debug_w2_harness"
  ],
  [
    "node-runtime",
    "display_fmt",
    "<NodeKind as Display>::fmt",
    95773472,
    50,
    "validator",
    "NodeKind"
  ]
]


def parse_elf_sections(obj: bytes) -> list[tuple[int, str, int, int, int, int, int, int]]:
    _exact_image_data(obj, "obj")
    if len(obj) < 64 or obj[:4] != b"\x7fELF":
        return []
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return []
    shstr_off = struct.unpack_from("<Q", obj, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, _ = (
            struct.unpack_from("<IIQQQQIIQQ", obj, off)
        )
        end = obj.index(b"\x00", shstr_off + sh_name)
        name = obj[shstr_off + sh_name : end].decode("utf-8", "replace")
        out.append((i, name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    return out


def extract_obj_functions(obj: bytes) -> list[tuple[str, bytes, list[dict]]]:
    _exact_image_data(obj, "obj")
    secs = parse_elf_sections(obj)
    if not secs:
        return []
    relas_by_sec: dict[int, list[dict]] = {}
    for s in secs:
        if s[2] == 4:
            rows = []
            for o in range(s[4], s[4] + s[5], 24):
                r_off, r_info, r_addend = struct.unpack_from("<QQq", obj, o)
                rows.append(
                    {
                        "offset": int(r_off),
                        "width": 4,
                        "kind": int(r_info & 0xFFFFFFFF),
                        "addend": int(r_addend),
                    }
                )
            rows.sort(key=lambda r: r["offset"])
            relas_by_sec[s[7]] = rows
    out = []
    for idx, name, _sh_type, _sh_addr, sh_offset, sh_size, _sh_link, _sh_info in secs:
        if not name.startswith(".text.") or sh_size == 0:
            continue
        if "fp_debug_w2_harness" not in name:
            continue
        body = obj[sh_offset : sh_offset + sh_size]
        rels = [r for r in relas_by_sec.get(idx, []) if 0 <= r["offset"] < sh_size]
        out.append((name, body, rels))
    return out


def compile_harness(rebuild: bool = False) -> tuple[list[tuple[str, bytes, list[dict]]], str]:
    _exact_bool(rebuild, "rebuild")
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    target_dir = Path(
        os.environ.get(
            "CARGO_TARGET_DIR",
            str(REPO_ROOT / "work" / "target" / "assets-fees-book-serde"),
        )
    )
    release_dir = target_dir / "release"
    deps_dir = release_dir / "deps"

    def _clean() -> None:
        bp = release_dir / "fp_debug_w2_harness"
        if bp.is_file():
            bp.unlink()
        if deps_dir.exists():
            for old in deps_dir.glob("fp_debug_w2_harness*"):
                if old.is_file():
                    old.unlink()

    if rebuild or not (deps_dir.exists() and any(deps_dir.glob("fp_debug_w2_harness*.rcgu.o"))):
        _clean()

    env = dict(
        os.environ,
        CARGO_BUILD_JOBS="4",
        CARGO_TARGET_DIR=str(target_dir),
        RUSTFLAGS="-C save-temps",
    )
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
    subprocess.check_call(cmd, cwd=HARNESS_DIR, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    objs = sorted(deps_dir.glob("fp_debug_w2_harness*.rcgu.o"))
    if not objs:
        _clean()
        subprocess.check_call(cmd, cwd=HARNESS_DIR, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        objs = sorted(deps_dir.glob("fp_debug_w2_harness*.rcgu.o"))

    pool: list[tuple[str, bytes, list[dict]]] = []
    for obj_path in objs:
        raw = obj_path.read_bytes()
        if raw[:4] == b"\x7fELF":
            pool.extend(extract_obj_functions(raw))
    return pool, ver


def load_rela_dyn(binary: bytes) -> dict[int, int]:
    _exact_image_data(binary, "binary")
    secs = parse_elf_sections(binary)
    m: dict[int, int] = {}
    for _i, name, _t, _a, so, ss, _l, _in in secs:
        if name == ".rela.dyn":
            for o in range(so, so + ss, 24):
                ro, ri, ra = struct.unpack_from("<QQq", binary, o)
                if (ri & 0xFFFFFFFF) == 8:
                    m[ro] = ra
            break
    return m


def verify_anchor(binary: bytes, rela: dict[int, int], start: int, size: int, kind: str, anchor: str) -> None:
    _exact_image_data(binary, "binary")
    _exact_dict(rela, "rela")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    _exact_str(kind, "kind")
    _exact_str(anchor, "anchor")
    tbytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (start - TEXT_VA) + size]
    needle = anchor.encode("ascii")
    for i in range(len(tbytes) - 7):
        if tbytes[i] in (0x48, 0x4C) and tbytes[i + 1] == 0x8D and (tbytes[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", tbytes, i + 3)[0]
            tgt = (start + i + 7) + disp
            if RODATA_VA <= tgt < RODATA_VA + RODATA_SZ:
                ro = RODATA_OFF + (tgt - RODATA_VA)
                if binary[ro : ro + len(needle)] == needle:
                    return
            elif DATA_REL_RO_VA <= tgt < DATA_REL_RO_VA + DATA_REL_RO_SZ:
                sp = rela.get(tgt)
                if sp is not None and RODATA_VA <= sp < RODATA_VA + RODATA_SZ:
                    ro = RODATA_OFF + (sp - RODATA_VA)
                    if binary[ro : ro + len(needle)] == needle:
                        return
    raise RuntimeError(f"anchor {anchor!r} not found in {kind} @0x{start:x}")


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def _to_int(val: object) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s.startswith(("0x", "0X")):
            try:
                return int(s, 16)
            except ValueError:
                return None
        if s.isdigit():
            return int(s)
    return None


def _collect_json_intervals(obj: object, out: list[tuple[int, int]]) -> None:
    _exact_list(out, "out")
    if isinstance(obj, dict):
        s: int | None = None
        e: int | None = None
        for sk, ek in (
            ("start", "end"), ("start_va", "end_va"), ("start_addr", "end_addr"),
            ("va_start", "va_end"), ("fde_start", "fde_end"),
        ):
            if sk in obj and ek in obj:
                s, e = _to_int(obj[sk]), _to_int(obj[ek])
                break
        if s is None:
            for sk, lk in (
                ("start", "size"), ("start_va", "size"), ("va", "size"), ("va", "len"),
                ("start", "length"), ("start_va", "bytes"), ("start_va", "size_bytes"), ("fde_start", "fde_size"),
            ):
                if sk in obj and lk in obj:
                    sv, lv = _to_int(obj[sk]), _to_int(obj[lk])
                    if sv is not None and lv is not None and sv >= TEXT_VA and 0 < lv < 0x1000000:
                        s, e = sv, sv + lv
                        break
        if s is not None and e is not None and s >= TEXT_VA and e > s and (e - s) < 0x1000000:
            out.append((s, e))
        for v in obj.values():
            _collect_json_intervals(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _collect_json_intervals(v, out)


def verify_non_overlap(records_windows: list[dict]) -> None:
    _exact_list(records_windows, "records_windows")
    intervals = sorted((int(w["start"], 16), int(w["end"], 16)) for w in records_windows)
    for (s1, e1), (s2, e2) in zip(intervals, intervals[1:]):
        if s2 < e1:
            raise RuntimeError(f"internal overlap: 0x{s1:x}..0x{e1:x} and 0x{s2:x}..0x{e2:x}")
    int_starts = [s for s, _ in intervals]

    def _check_against(bs: int, be: int, src: str, allow_exact: bool = False) -> None:
        idx = bisect.bisect_right(int_starts, bs) - 1
        for j in (idx, idx + 1):
            if 0 <= j < len(intervals):
                s, e = intervals[j]
                if s < be and bs < e:
                    if allow_exact and (s, e) == (bs, be):
                        continue
                    raise RuntimeError(f"overlap with {src}: 0x{s:x}..0x{e:x} vs 0x{bs:x}..0x{be:x}")

    bw = json.loads(BYTE_WINDOWS_JSON.read_text(encoding="utf-8"))
    for w in bw.get("windows", []):
        bs = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        be = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        wid = str(w.get("id", w.get("unit", "")))
        allow_self = "dependency" not in w and wid.startswith("node115-fp-dbg-w2-")
        _check_against(bs, be, f"research/byte-windows.json ({wid})", allow_exact=allow_self)

    own_name = PACKET_DIR.name
    for jpath in sorted(WORK_ITEMS_DIR.glob("*/*.json")):
        pkt = jpath.parent.name
        if pkt == own_name or not any(tag in pkt for tag in SIBLING_PACKET_TAGS):
            continue
        sib_intervals: list[tuple[int, int]] = []
        _collect_json_intervals(json.loads(jpath.read_text(encoding="utf-8")), sib_intervals)
        allow_cons = pkt.startswith("RE-001-node115-first-party-wave") and pkt.endswith("-consolidation")
        for bs, be in sib_intervals:
            _check_against(bs, be, f"sibling packet {pkt}", allow_exact=allow_cons)


def build_records(rebuild: bool = False) -> tuple[dict, bytes]:
    _exact_bool(rebuild, "rebuild")
    binary = BINARY_PATH.read_bytes()
    actual_sha = hashlib.sha256(binary).hexdigest()
    if actual_sha != EXPECTED_BINARY_SHA256 or len(binary) != EXPECTED_BINARY_SIZE:
        raise RuntimeError("target binary sha256/size mismatch")
    fdes = load_fde_map()
    rela = load_rela_dyn(binary)
    pool, rustc_ver = compile_harness(rebuild=rebuild)

    pool_by_size: dict[int, list[tuple[str, bytes, list[dict]]]] = {}
    for item in pool:
        pool_by_size.setdefault(len(item[1]), []).append(item)

    windows: list[dict] = []
    bodies = bytearray()
    body_offset_by_sha: dict[str, int] = {}

    for comp, kind, label, start, size, anchor_val, sym_hint in TARGET_WINDOWS:
        end = start + size
        if fdes.get(start) != end:
            raise RuntimeError(f"FDE mismatch for {label} at 0x{start:x}..0x{end:x}")
        verify_anchor(binary, rela, start, size, kind, anchor_val)
        target_bytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (end - TEXT_VA)]

        best = None
        for sym, cbytes, rels in pool_by_size.get(size, []):
            if sym_hint not in sym:
                continue
            try:
                cmp_res = byte_progress.compare(cbytes, target_bytes, rels)
            except ValueError:
                continue
            if cmp_res["relocation_qualified"]:
                raw_eq = cmp_res["raw_equal_bytes"]
                if best is None or raw_eq > best[1]:
                    best = (sym, raw_eq, rels, cbytes)
        if best is None:
            raise RuntimeError(f"no 0-diff compiled match for {label} @0x{start:x} ({size} B)")
        sym, raw_eq, rels, cbytes = best
        c_sha = hashlib.sha256(cbytes).hexdigest()
        if c_sha in body_offset_by_sha:
            body_offset = body_offset_by_sha[c_sha]
        else:
            body_offset = len(bodies)
            bodies.extend(cbytes)
            body_offset_by_sha[c_sha] = body_offset

        windows.append(
            {
                "id": f"node115-fp-dbg-w2-{comp}-{start:x}",
                "component": comp,
                "kind": kind,
                "label": label,
                "start": hex(start),
                "end": hex(end),
                "size": size,
                "raw_equal_bytes": raw_eq,
                "body_offset": body_offset,
                "body_sha256": c_sha,
                "target_body_sha256": hashlib.sha256(target_bytes).hexdigest(),
                "relocations": rels,
                "relocation_offsets": [r["offset"] for r in rels],
                "non_reloc_diffs": 0,
                "compiled_symbol": sym,
                "anchor_kind": "rodata",
                "anchor": anchor_val,
            }
        )

    verify_non_overlap(windows)
    total_bytes = sum(w["size"] for w in windows)
    total_raw = sum(w["raw_equal_bytes"] for w in windows)
    by_comp: dict[str, dict[str, int]] = {}
    by_kind: dict[str, dict[str, int]] = {}
    for w in windows:
        c = by_comp.setdefault(w["component"], {"windows": 0, "bytes": 0, "raw_equal_bytes": 0})
        c["windows"] += 1
        c["bytes"] += w["size"]
        c["raw_equal_bytes"] += w["raw_equal_bytes"]
        k = by_kind.setdefault(w["kind"], {"windows": 0, "bytes": 0, "raw_equal_bytes": 0})
        k["windows"] += 1
        k["bytes"] += w["size"]
        k["raw_equal_bytes"] += w["raw_equal_bytes"]

    rec = {
        "schema_version": 1,
        "work_item": "RE-001-node115-first-party-debug-wave2-census",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "compiler": {
            "rustc_version": rustc_ver,
            "flags": ["--edition=2021", "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin"],
            "locked_dependencies": ["tikv-jemallocator = \"=0.6.0\""],
        },
        "bodies_size": len(bodies),
        "unique_bodies": len(body_offset_by_sha),
        "bodies_sha256": hashlib.sha256(bytes(bodies)).hexdigest(),
        "summary": {
            "windows": len(windows),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw,
            "relocation_qualified_windows": len(windows),
            "by_kind": dict(sorted(by_kind.items())),
            "by_component": dict(sorted(by_comp.items())),
        },
        "windows": windows,
    }
    return rec, bytes(bodies)


def verify_records_against_live(recorded: dict, live: dict, bodies_on_disk: bytes, live_bodies: bytes) -> None:
    _exact_dict(recorded, "recorded")
    _exact_dict(live, "live")
    _exact_image_data(bodies_on_disk, "bodies_on_disk")
    _exact_image_data(live_bodies, "live_bodies")
    if recorded["target_binary"] != live["target_binary"]:
        raise AssertionError("target_binary mismatch")
    if recorded["bodies_sha256"] != live["bodies_sha256"] or bodies_on_disk != live_bodies:
        raise AssertionError("bodies.bin sha256/content mismatch")
    if recorded["summary"] != live["summary"]:
        raise AssertionError("summary mismatch")
    if len(recorded["windows"]) != len(live["windows"]):
        raise AssertionError("window count mismatch")
    for rw, lw in zip(recorded["windows"], live["windows"]):
        for key in (
            "id", "component", "kind", "label", "start", "end", "size",
            "raw_equal_bytes", "body_offset", "body_sha256", "target_body_sha256",
            "relocations", "relocation_offsets", "non_reloc_diffs", "anchor_kind", "anchor",
        ):
            if rw[key] != lw[key]:
                raise AssertionError(f"window field {key} mismatch at {rw['start']}")


def run_negative_controls(recorded: dict, live: dict, bodies: bytes) -> int:
    _exact_dict(recorded, "recorded")
    _exact_dict(live, "live")
    _exact_image_data(bodies, "bodies")
    mutations = [
        ("bad_window_count", lambda r: r["summary"].update({"windows": 999})),
        ("bad_fde_size", lambda r: r["windows"][0].update({"size": 99})),
        ("bad_non_reloc_diff", lambda r: r["windows"][0].update({"non_reloc_diffs": 1})),
        ("bad_anchor", lambda r: r["windows"][0].update({"anchor": "corrupted anchor"})),
    ]
    rejected = 0
    for name, mutate in mutations:
        bad = copy.deepcopy(recorded)
        mutate(bad)
        try:
            verify_records_against_live(bad, live, bodies, bodies)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} unexpectedly passed")
    return rejected


def main() -> int:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()

    live, live_bodies = build_records(rebuild=args.rebuild)
    if args.write:
        BODIES_PATH.write_bytes(live_bodies)
        WINDOWS_PATH.write_text(json.dumps(live, indent=2) + "\n", encoding="utf-8")
        print(
            f"WROTE {WINDOWS_PATH} & {BODIES_PATH} ({len(live_bodies)} B deduplicated across "
            f"{live['unique_bodies']} unique bodies): windows={live['summary']['windows']}, "
            f"total_bytes={live['summary']['total_bytes']}, raw_equal={live['summary']['raw_equal_bytes']}"
        )
        return 0

    recorded = json.loads(WINDOWS_PATH.read_text(encoding="utf-8"))
    bodies_on_disk = BODIES_PATH.read_bytes()
    verify_records_against_live(recorded, live, bodies_on_disk, live_bodies)
    neg = run_negative_controls(recorded, live, bodies_on_disk) if args.self_test else 0
    sm = live["summary"]
    print(
        f"PASS: {sm['windows']}/{sm['windows']} relocation-qualified, "
        f"{sm['total_bytes']} B ({sm['raw_equal_bytes']} raw-equal = "
        f"{100.0 * sm['raw_equal_bytes'] / sm['total_bytes']:.2f}%, "
        f"components={len(sm['by_component'])}), {neg}/4 negative controls rejected"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
