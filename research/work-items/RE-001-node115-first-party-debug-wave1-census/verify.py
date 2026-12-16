#!/usr/bin/env python3
"""Compile pure-std main.rs with rustc +1.95.0 (ThinLTO) and verify 812 strictly disjoint
pure first-party Debug::fmt + Visitor::expecting FDE byte matches against node #115 via
tools/byte_progress.py::compare."""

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
    _exact_str(EXPECTED_BINARY_SHA256, "expected binary sha256")
    _exact_int(EXPECTED_BINARY_SIZE, "expected binary size", 1 << 512, -(1 << 512))
    _exact_path(FDE_TSV, "fde tsv")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(REPO_ROOT, "repo root")
    _exact_int(RODATA_OFF, "rodata off", 1 << 512, -(1 << 512))
    _exact_int(RODATA_SZ, "rodata sz", 1 << 512, -(1 << 512))
    _exact_int(RODATA_VA, "rodata va", 1 << 512, -(1 << 512))
    _exact_tuple(SIBLING_PACKET_TAGS, "sibling packet tags")
    _exact_pinned(SIBLING_PACKET_TAGS, "sibling packet tags")
    _exact_path(SRC_PATH, "src path")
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
SRC_PATH = PACKET_DIR / "main.rs"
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

# 812 strictly disjoint pure first-party FDEs (24,797 B):
# [component, kind, label, start_va, size, rodata_anchor, sym_hint]
TARGET_WINDOWS: list[list] = [
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct SealedHeaderWire)",
    36656896,
    25,
    "struct SealedHeaderWire",
    "fp_expecting_len_23"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(enum DelayedActionBroadcaster)",
    36657152,
    25,
    "enum DelayedActionBroadcaster",
    "fp_expecting_len_29"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedOutcomeNameAndDescription)",
    36657792,
    25,
    "tuple struct UnvalidatedOutcomeNameAndDescription",
    "fp_expecting_len_49"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct SignedAuthorizationWire)",
    36657824,
    25,
    "struct SignedAuthorizationWire",
    "fp_expecting_len_30"
  ],
  [
    "orderbook",
    "debug_fmt",
    "<&LevelKey as Debug>::fmt",
    37873568,
    296,
    "LevelKey",
    "RF$T"
  ],
  [
    "orderbook",
    "debug_fmt",
    "<&&BookOrderKey as Debug>::fmt",
    37878240,
    299,
    "BookOrderKey",
    "RF$T"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(struct StartFeeTrialAction)",
    37880128,
    25,
    "struct StartFeeTrialAction",
    "fp_expecting_len_26"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(tuple struct PriorityRate)",
    37880384,
    25,
    "tuple struct PriorityRate",
    "fp_expecting_len_25"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Broadcaster)",
    37880480,
    25,
    "tuple struct Broadcaster",
    "fp_expecting_len_24"
  ],
  [
    "orderbook",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Oid)",
    37880544,
    25,
    "tuple struct Oid",
    "fp_expecting_len_16"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityKey)",
    37880608,
    25,
    "struct PriorityKey",
    "fp_expecting_len_18"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct AgentSetAbstractionAction)",
    37881040,
    25,
    "struct AgentSetAbstractionAction",
    "fp_expecting_len_32"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityDequeEntry)",
    37881232,
    25,
    "struct PriorityDequeEntry",
    "fp_expecting_len_25"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemUsdClassTransferAction)",
    37881296,
    25,
    "struct SystemUsdClassTransferAction",
    "fp_expecting_len_35"
  ],
  [
    "orderbook",
    "visitor_expecting",
    "Visitor::expecting(struct Half)",
    37881328,
    25,
    "struct Half",
    "fp_expecting_len_11"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct RateCurve)",
    37881456,
    25,
    "struct RateCurve",
    "fp_expecting_len_16"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct AssetWire)",
    37881856,
    25,
    "tuple struct AssetWire",
    "fp_expecting_len_22"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Perp)",
    37881920,
    25,
    "tuple struct Perp",
    "fp_expecting_len_17"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemApproveBuilderFeeAction)",
    37881952,
    25,
    "struct SystemApproveBuilderFeeAction",
    "fp_expecting_len_36"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Address)",
    37881984,
    25,
    "tuple struct Address",
    "fp_expecting_len_20"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct RawRateCurve)",
    37882048,
    25,
    "struct RawRateCurve",
    "fp_expecting_len_19"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct AgentSendAssetAction)",
    37882272,
    25,
    "struct AgentSendAssetAction",
    "fp_expecting_len_27"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(tuple struct DestinationChainId)",
    37882464,
    25,
    "tuple struct DestinationChainId",
    "fp_expecting_len_31"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct UserPortfolioMarginAction)",
    37882592,
    25,
    "struct UserPortfolioMarginAction",
    "fp_expecting_len_32"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct UserDexAbstractionAction)",
    37882656,
    25,
    "struct UserDexAbstractionAction",
    "fp_expecting_len_31"
  ],
  [
    "foundation",
    "debug_fmt",
    "base::Time::fmt",
    37994928,
    293,
    "Time",
    "Time"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(tuple struct L1Hash)",
    38436208,
    25,
    "tuple struct L1Hash",
    "fp_expecting_len_19"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedCollection)",
    38436240,
    25,
    "tuple struct UnvalidatedCollection",
    "fp_expecting_len_34"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedString)",
    38436272,
    25,
    "tuple struct UnvalidatedString",
    "fp_expecting_len_30"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedVec)",
    38436304,
    25,
    "tuple struct UnvalidatedVec",
    "fp_expecting_len_27"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedMap)",
    38436336,
    25,
    "tuple struct UnvalidatedMap",
    "fp_expecting_len_27"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedSet)",
    38436368,
    25,
    "tuple struct UnvalidatedSet",
    "fp_expecting_len_27"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct User)",
    38436400,
    25,
    "tuple struct User",
    "fp_expecting_len_17"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UpdateUserLeverageAction)",
    39760880,
    25,
    "struct UpdateUserLeverageAction",
    "fp_expecting_len_31"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Unvalidated)",
    39761008,
    25,
    "tuple struct Unvalidated",
    "fp_expecting_len_24"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct PerpCoin)",
    39761136,
    25,
    "tuple struct PerpCoin",
    "fp_expecting_len_21"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct TokenName)",
    39761264,
    25,
    "tuple struct TokenName",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum TemplateRole)",
    39761696,
    25,
    "enum TemplateRole",
    "fp_expecting_len_17"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Token)",
    39761760,
    25,
    "tuple struct Token",
    "fp_expecting_len_18"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct LiquidateAction)",
    39761824,
    25,
    "struct LiquidateAction",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct TemplateTracker)",
    39762112,
    25,
    "struct TemplateTracker",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Template)",
    39762272,
    25,
    "struct Template",
    "fp_expecting_len_15"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum Hint)",
    39762336,
    25,
    "enum Hint",
    "fp_expecting_len_09"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ReferenceOracleKey::Perp)",
    39762400,
    25,
    "tuple variant ReferenceOracleKey::Perp",
    "fp_expecting_len_38"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant TemplateRole::QuestionOutcome)",
    39762768,
    25,
    "struct variant TemplateRole::QuestionOutcome",
    "fp_expecting_len_44"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ReferenceOracle)",
    39762832,
    25,
    "struct ReferenceOracle",
    "fp_expecting_len_22"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct variant Leverage::Isolated)",
    39763072,
    25,
    "struct variant Leverage::Isolated",
    "fp_expecting_len_33"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct TemplateId)",
    39763168,
    25,
    "tuple struct TemplateId",
    "fp_expecting_len_23"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant TemplateRole::StandaloneOutcome)",
    39763200,
    25,
    "struct variant TemplateRole::StandaloneOutcome",
    "fp_expecting_len_46"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(unit struct AgentEnableDexAbstractionAction)",
    40506640,
    25,
    "unit struct AgentEnableDexAbstractionAction",
    "fp_expecting_len_43"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Time)",
    40507392,
    25,
    "tuple struct Time",
    "fp_expecting_len_17"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(unit struct NoopAction)",
    40508176,
    25,
    "unit struct NoopAction",
    "fp_expecting_len_22"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Share)",
    40508240,
    25,
    "tuple struct Share",
    "fp_expecting_len_18"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum BoleOperation)",
    40508560,
    25,
    "enum BoleOperation",
    "fp_expecting_len_18"
  ],
  [
    "abci",
    "visitor_expecting",
    "Visitor::expecting(tuple struct L1TxHash)",
    41365616,
    25,
    "tuple struct L1TxHash",
    "fp_expecting_len_21"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct OutcomeTracker)",
    41365712,
    25,
    "struct OutcomeTracker",
    "fp_expecting_len_21"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ReferenceOracleConfigs)",
    41365776,
    25,
    "struct ReferenceOracleConfigs",
    "fp_expecting_len_29"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct FundingTracker)",
    41366032,
    25,
    "struct FundingTracker",
    "fp_expecting_len_21"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct BolePool)",
    41366640,
    25,
    "struct BolePool",
    "fp_expecting_len_15"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct BucketLimits)",
    41366672,
    25,
    "struct BucketLimits",
    "fp_expecting_len_19"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UserBalance)",
    41366736,
    25,
    "struct UserBalance",
    "fp_expecting_len_18"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(struct TokenGenesis)",
    41366768,
    25,
    "struct TokenGenesis",
    "fp_expecting_len_19"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct DelayedAction)",
    41366800,
    25,
    "struct DelayedAction",
    "fp_expecting_len_20"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum OutcomeSubDeployerActionVariant)",
    41366960,
    25,
    "enum OutcomeSubDeployerActionVariant",
    "fp_expecting_len_36"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Annotation)",
    41367248,
    25,
    "struct Annotation",
    "fp_expecting_len_17"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct MarginTableSerde)",
    41367344,
    25,
    "struct MarginTableSerde",
    "fp_expecting_len_23"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct DeployerState)",
    41367376,
    25,
    "struct DeployerState",
    "fp_expecting_len_20"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct DelayedActionId)",
    41367664,
    25,
    "struct DelayedActionId",
    "fp_expecting_len_22"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SetGlobalAction)",
    41367760,
    25,
    "struct SetGlobalAction",
    "fp_expecting_len_22"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigTracker)",
    41367792,
    25,
    "struct MultiSigTracker",
    "fp_expecting_len_22"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct PortfolioMarginReturns)",
    41367920,
    25,
    "tuple struct PortfolioMarginReturns",
    "fp_expecting_len_35"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct Context)",
    41367952,
    25,
    "struct Context",
    "fp_expecting_len_14"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ValidatorL1UpdateReferenceOracleAction)",
    41368016,
    25,
    "struct ValidatorL1UpdateReferenceOracleAction",
    "fp_expecting_len_45"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UnvalidatedAnnotation)",
    41368080,
    25,
    "struct UnvalidatedAnnotation",
    "fp_expecting_len_28"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct ActionDelayer)",
    41368400,
    25,
    "struct ActionDelayer",
    "fp_expecting_len_20"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct MarginTierSerde)",
    41368560,
    25,
    "struct MarginTierSerde",
    "fp_expecting_len_22"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Boms)",
    41368624,
    25,
    "tuple struct Boms",
    "fp_expecting_len_17"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Clearinghouses)",
    41368688,
    25,
    "tuple struct Clearinghouses",
    "fp_expecting_len_27"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum ReferenceOracleScalar)",
    41368752,
    25,
    "enum ReferenceOracleScalar",
    "fp_expecting_len_26"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum ReferenceOracleMode)",
    41368848,
    25,
    "enum ReferenceOracleMode",
    "fp_expecting_len_24"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct BucketCounter)",
    41368880,
    25,
    "struct BucketCounter",
    "fp_expecting_len_20"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct ActionTracker)",
    41368912,
    25,
    "struct ActionTracker",
    "fp_expecting_len_20"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigSigners)",
    41369072,
    25,
    "struct MultiSigSigners",
    "fp_expecting_len_22"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ReferenceOracleConfig)",
    41369104,
    25,
    "struct ReferenceOracleConfig",
    "fp_expecting_len_28"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ReferenceOracleConfigChange)",
    41369264,
    25,
    "struct ReferenceOracleConfigChange",
    "fp_expecting_len_34"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SystemNonce)",
    41369488,
    25,
    "tuple struct SystemNonce",
    "fp_expecting_len_24"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ScalarUpdates)",
    41369712,
    25,
    "struct ScalarUpdates",
    "fp_expecting_len_20"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UserStates)",
    41369744,
    25,
    "struct UserStates",
    "fp_expecting_len_17"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Discount)",
    41369776,
    25,
    "tuple struct Discount",
    "fp_expecting_len_21"
  ],
  [
    "foundation",
    "debug_fmt",
    "base::Time::fmt",
    41447344,
    293,
    "Time",
    "Time"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(enum GrowthMode)",
    43173648,
    25,
    "enum GrowthMode",
    "fp_expecting_len_15"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct UniqueKeyState)",
    43173744,
    25,
    "struct UniqueKeyState",
    "fp_expecting_len_21"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterTokensAndQuestionArgs)",
    43173776,
    25,
    "struct RegisterTokensAndQuestionArgs",
    "fp_expecting_len_36"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetUsdcRouting::PreferCctp)",
    43173840,
    25,
    "struct variant SetUsdcRouting::PreferCctp",
    "fp_expecting_len_41"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct EvmEscrowLimits)",
    43173872,
    25,
    "struct EvmEscrowLimits",
    "fp_expecting_len_22"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum MarginMode)",
    43173904,
    25,
    "enum MarginMode",
    "fp_expecting_len_15"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(enum EventType)",
    43173968,
    25,
    "enum EventType",
    "fp_expecting_len_14"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(struct RawSignatureTracker)",
    43174000,
    25,
    "struct RawSignatureTracker",
    "fp_expecting_len_26"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct NewPriorityRateDelayParams)",
    43174064,
    25,
    "struct NewPriorityRateDelayParams",
    "fp_expecting_len_33"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ValidatorL1VoteAction::CanonicalTokenDeployer)",
    43174160,
    25,
    "tuple variant ValidatorL1VoteAction::CanonicalTokenDeployer",
    "fp_expecting_len_59"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct FinishedDeposit)",
    43174224,
    25,
    "struct FinishedDeposit",
    "fp_expecting_len_22"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetEvmPrecompileEnabled)",
    43174256,
    25,
    "struct variant VoteGlobalAction::SetEvmPrecompileEnabled",
    "fp_expecting_len_56"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::RateLimit)",
    43174288,
    25,
    "struct variant SetBole::RateLimit",
    "fp_expecting_len_33"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetUsdcEvmContract::Link)",
    43174416,
    25,
    "struct variant SetUsdcEvmContract::Link",
    "fp_expecting_len_39"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct GasAuctionChangeParams)",
    43174544,
    25,
    "struct GasAuctionChangeParams",
    "fp_expecting_len_29"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct ValueState)",
    43174640,
    25,
    "struct ValueState",
    "fp_expecting_len_17"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemSendAssetAction)",
    43174768,
    25,
    "struct SystemSendAssetAction",
    "fp_expecting_len_28"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct L1ValidatorVoteBridgeDepositAction)",
    43174800,
    25,
    "struct L1ValidatorVoteBridgeDepositAction",
    "fp_expecting_len_41"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant OutcomeDeployOperation::RegisterQuestionFromTemplate)",
    43174864,
    25,
    "struct variant OutcomeDeployOperation::RegisterQuestionFromTemplate",
    "fp_expecting_len_67"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Aqav2DailyInterestRecord)",
    43174896,
    25,
    "struct Aqav2DailyInterestRecord",
    "fp_expecting_len_31"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexOpenInterestCap)",
    43174928,
    25,
    "struct variant VoteGlobalAction::SetPerpDexOpenInterestCap",
    "fp_expecting_len_58"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetHip3BackstopLiquidatorParams)",
    43175024,
    25,
    "struct variant VoteGlobalAction::SetHip3BackstopLiquidatorParams",
    "fp_expecting_len_64"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(enum GasAuctionName)",
    43175120,
    25,
    "enum GasAuctionName",
    "fp_expecting_len_19"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetReferenceOracleConfig)",
    43175152,
    25,
    "struct variant VoteGlobalAction::SetReferenceOracleConfig",
    "fp_expecting_len_57"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct DestinationAndUsd)",
    43175216,
    25,
    "struct DestinationAndUsd",
    "fp_expecting_len_24"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::EnableQuoteToken)",
    43175248,
    25,
    "struct variant VoteGlobalAction::EnableQuoteToken",
    "fp_expecting_len_49"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UnvalidatedNamedOutcomeTemplateInstance)",
    43175344,
    25,
    "struct UnvalidatedNamedOutcomeTemplateInstance",
    "fp_expecting_len_46"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SettleQuestionArgs)",
    43175376,
    25,
    "struct SettleQuestionArgs",
    "fp_expecting_len_25"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct UserAndNonce)",
    43175440,
    25,
    "struct UserAndNonce",
    "fp_expecting_len_19"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemBoleAction)",
    43175504,
    25,
    "struct SystemBoleAction",
    "fp_expecting_len_23"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::HaltPerpTrading)",
    43175760,
    25,
    "struct variant VoteGlobalAction::HaltPerpTrading",
    "fp_expecting_len_48"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::QuarantineUser)",
    43175824,
    25,
    "tuple variant VoteGlobalAction::QuarantineUser",
    "fp_expecting_len_46"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum UnvalidatedTemplateRole)",
    43175920,
    25,
    "enum UnvalidatedTemplateRole",
    "fp_expecting_len_28"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UnvalidatedReferenceOracleConfigChange)",
    43175952,
    25,
    "struct UnvalidatedReferenceOracleConfigChange",
    "fp_expecting_len_45"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::CancelUserOrders)",
    43175984,
    25,
    "tuple variant VoteGlobalAction::CancelUserOrders",
    "fp_expecting_len_48"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SettleOutcomeArgs)",
    43176048,
    25,
    "struct SettleOutcomeArgs",
    "fp_expecting_len_24"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetCoreWriterActionEnabled)",
    43176112,
    25,
    "struct variant VoteGlobalAction::SetCoreWriterActionEnabled",
    "fp_expecting_len_59"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant ValidatorL1VoteAction::ModifyAqav2)",
    43176144,
    25,
    "struct variant ValidatorL1VoteAction::ModifyAqav2",
    "fp_expecting_len_49"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant UnvalidatedTemplateRole::StandaloneOutcome)",
    43176176,
    25,
    "struct variant UnvalidatedTemplateRole::StandaloneOutcome",
    "fp_expecting_len_57"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct BoleAction)",
    43176208,
    25,
    "struct BoleAction",
    "fp_expecting_len_17"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexMaxNUsersWithPositions)",
    43176240,
    25,
    "struct variant VoteGlobalAction::SetPerpDexMaxNUsersWithPositions",
    "fp_expecting_len_65"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(struct SubAccountModifyAction)",
    43176272,
    25,
    "struct SubAccountModifyAction",
    "fp_expecting_len_29"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterTokensAndOutcomeArgs)",
    43176304,
    25,
    "struct RegisterTokensAndOutcomeArgs",
    "fp_expecting_len_35"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ValidatorL1VoteAction::DisablePerpDex)",
    43176336,
    25,
    "tuple variant ValidatorL1VoteAction::DisablePerpDex",
    "fp_expecting_len_51"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetL1HashAdditionalRequirements)",
    43176368,
    25,
    "struct variant VoteGlobalAction::SetL1HashAdditionalRequirements",
    "fp_expecting_len_64"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant UsdcRouting::PreferCctp)",
    43176432,
    25,
    "struct variant UsdcRouting::PreferCctp",
    "fp_expecting_len_38"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::ModifyReferrer)",
    43176528,
    25,
    "struct variant VoteGlobalAction::ModifyReferrer",
    "fp_expecting_len_47"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedKeyword)",
    43176560,
    25,
    "tuple struct UnvalidatedKeyword",
    "fp_expecting_len_31"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetAqav2InterestEnabled)",
    43176592,
    25,
    "struct variant VoteGlobalAction::SetAqav2InterestEnabled",
    "fp_expecting_len_56"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(struct TestnetReassessFeesAction)",
    43176656,
    25,
    "struct TestnetReassessFeesAction",
    "fp_expecting_len_32"
  ],
  [
    "orderbook",
    "visitor_expecting",
    "Visitor::expecting(struct TrailingStopOrderAction)",
    43176688,
    25,
    "struct TrailingStopOrderAction",
    "fp_expecting_len_30"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UnvalidatedTemplateInstance)",
    43176752,
    25,
    "struct UnvalidatedTemplateInstance",
    "fp_expecting_len_34"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(struct Ownership)",
    43176816,
    25,
    "struct Ownership",
    "fp_expecting_len_16"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration)",
    43176880,
    25,
    "struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration",
    "fp_expecting_len_68"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ValidatorL1VoteAction::AllowHip3GrowthMode)",
    43176944,
    25,
    "tuple variant ValidatorL1VoteAction::AllowHip3GrowthMode",
    "fp_expecting_len_56"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexTransferLimits)",
    43176976,
    25,
    "struct variant VoteGlobalAction::SetPerpDexTransferLimits",
    "fp_expecting_len_57"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::ModifyNonCirculatingSupply)",
    43177008,
    25,
    "struct variant VoteGlobalAction::ModifyNonCirculatingSupply",
    "fp_expecting_len_59"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::BackstopLiquidatorTokenParams)",
    43177072,
    25,
    "struct variant SetBole::BackstopLiquidatorTokenParams",
    "fp_expecting_len_53"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::SetMaxOiPerSecond)",
    43177104,
    25,
    "tuple variant VoteGlobalAction::SetMaxOiPerSecond",
    "fp_expecting_len_49"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::Adl)",
    43177136,
    25,
    "struct variant SetBole::Adl",
    "fp_expecting_len_27"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct UserAndUsd)",
    43177168,
    25,
    "struct UserAndUsd",
    "fp_expecting_len_17"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct AgentTracker)",
    43177232,
    25,
    "struct AgentTracker",
    "fp_expecting_len_19"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemSpotSendAction)",
    43177264,
    25,
    "struct SystemSpotSendAction",
    "fp_expecting_len_27"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct TokenId)",
    43177296,
    25,
    "tuple struct TokenId",
    "fp_expecting_len_20"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(enum SignatureTrackerName)",
    43177328,
    25,
    "enum SignatureTrackerName",
    "fp_expecting_len_25"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetEvmBlockDuration)",
    43177360,
    25,
    "struct variant VoteGlobalAction::SetEvmBlockDuration",
    "fp_expecting_len_52"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct RawMarginTier)",
    43177392,
    25,
    "struct RawMarginTier",
    "fp_expecting_len_20"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant OutcomeDeployOperation::ChangeOutcomeDescription)",
    43177424,
    25,
    "struct variant OutcomeDeployOperation::ChangeOutcomeDescription",
    "fp_expecting_len_63"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::DeployGasAuctionChange)",
    43177488,
    25,
    "tuple variant VoteGlobalAction::DeployGasAuctionChange",
    "fp_expecting_len_54"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct FinalizeEvmContractAction)",
    43177520,
    25,
    "struct FinalizeEvmContractAction",
    "fp_expecting_len_32"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterReferrerAction)",
    43177552,
    25,
    "struct RegisterReferrerAction",
    "fp_expecting_len_29"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::UserIsUnrewarded)",
    43177584,
    25,
    "tuple variant VoteGlobalAction::UserIsUnrewarded",
    "fp_expecting_len_48"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(struct variant VaultRelationship::Parent)",
    43177616,
    25,
    "struct variant VaultRelationship::Parent",
    "fp_expecting_len_40"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetOutcomeConstants)",
    43177680,
    25,
    "struct variant VoteGlobalAction::SetOutcomeConstants",
    "fp_expecting_len_52"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct DeployerSendToEvmForFrozenUserAction)",
    43177712,
    25,
    "struct DeployerSendToEvmForFrozenUserAction",
    "fp_expecting_len_43"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetHardPolicy)",
    43177744,
    25,
    "struct variant VoteGlobalAction::SetHardPolicy",
    "fp_expecting_len_46"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(enum GasAuctionChange)",
    43177776,
    25,
    "enum GasAuctionChange",
    "fp_expecting_len_21"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedKeywordToValue)",
    43177808,
    25,
    "tuple struct UnvalidatedKeywordToValue",
    "fp_expecting_len_38"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct OutcomeDeployAction)",
    43177840,
    25,
    "struct OutcomeDeployAction",
    "fp_expecting_len_26"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ValidatorL1VoteAction::QuarantineUser)",
    43177968,
    25,
    "tuple variant ValidatorL1VoteAction::QuarantineUser",
    "fp_expecting_len_51"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::Reserve)",
    43178032,
    25,
    "struct variant SetBole::Reserve",
    "fp_expecting_len_31"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexOpenInterestSzCapPerPerp)",
    43178064,
    25,
    "struct variant VoteGlobalAction::SetPerpDexOpenInterestSzCapPerPerp",
    "fp_expecting_len_67"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant OutcomeDeployOperation::ChangeQuestionDescription)",
    43178096,
    25,
    "struct variant OutcomeDeployOperation::ChangeQuestionDescription",
    "fp_expecting_len_64"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UserTokenState)",
    43178128,
    25,
    "struct UserTokenState",
    "fp_expecting_len_21"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct EvmContract)",
    43178160,
    25,
    "struct EvmContract",
    "fp_expecting_len_18"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum UsdcRouting)",
    43178192,
    25,
    "enum UsdcRouting",
    "fp_expecting_len_16"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetReserveAccumulator)",
    43178320,
    25,
    "struct variant VoteGlobalAction::SetReserveAccumulator",
    "fp_expecting_len_54"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct DepositVoteStats)",
    43178384,
    25,
    "struct DepositVoteStats",
    "fp_expecting_len_23"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct ValidatorSignWithdrawalAction)",
    43178416,
    25,
    "struct ValidatorSignWithdrawalAction",
    "fp_expecting_len_36"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::UserCanLiquidate)",
    43178512,
    25,
    "tuple variant VoteGlobalAction::UserCanLiquidate",
    "fp_expecting_len_48"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::TestnetAction)",
    43178640,
    25,
    "struct variant SetBole::TestnetAction",
    "fp_expecting_len_37"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(enum QuoteTokenStatus)",
    43178672,
    25,
    "enum QuoteTokenStatus",
    "fp_expecting_len_21"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetOutcomeFeeScale)",
    43178704,
    25,
    "struct variant VoteGlobalAction::SetOutcomeFeeScale",
    "fp_expecting_len_51"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterTemplateArgs)",
    43178736,
    25,
    "struct RegisterTemplateArgs",
    "fp_expecting_len_27"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterAssetRequest)",
    43178864,
    25,
    "struct RegisterAssetRequest",
    "fp_expecting_len_27"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct Hip3LiquidatorTransferAction)",
    43178960,
    25,
    "struct Hip3LiquidatorTransferAction",
    "fp_expecting_len_35"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterTemplateGroupArgs)",
    43179024,
    25,
    "struct RegisterTemplateGroupArgs",
    "fp_expecting_len_32"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant UnvalidatedTemplateRole::QuestionOutcome)",
    43179056,
    25,
    "struct variant UnvalidatedTemplateRole::QuestionOutcome",
    "fp_expecting_len_55"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct RawMarginTable)",
    43179152,
    25,
    "struct RawMarginTable",
    "fp_expecting_len_21"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::ModifyBroadcaster)",
    43179184,
    25,
    "tuple variant VoteGlobalAction::ModifyBroadcaster",
    "fp_expecting_len_49"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct ExtraAgent)",
    43179216,
    25,
    "struct ExtraAgent",
    "fp_expecting_len_17"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(struct VoteGlobalVaultModification)",
    43179440,
    25,
    "struct VoteGlobalVaultModification",
    "fp_expecting_len_34"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexDailyPxRange)",
    43179472,
    25,
    "struct variant VoteGlobalAction::SetPerpDexDailyPxRange",
    "fp_expecting_len_55"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::ResetIndex)",
    43179504,
    25,
    "struct variant SetBole::ResetIndex",
    "fp_expecting_len_34"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct TopUpStrictIsolatedMarginAction)",
    43179536,
    25,
    "struct TopUpStrictIsolatedMarginAction",
    "fp_expecting_len_38"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterAssetRequest2)",
    43179568,
    25,
    "struct RegisterAssetRequest2",
    "fp_expecting_len_28"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant OutcomeDeployOperation::RegisterAndAssociateNamedOutcome)",
    43179600,
    25,
    "struct variant OutcomeDeployOperation::RegisterAndAssociateNamedOutcome",
    "fp_expecting_len_71"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct MainAgent)",
    43179664,
    25,
    "struct MainAgent",
    "fp_expecting_len_16"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct OracleUpdates)",
    43713392,
    25,
    "struct OracleUpdates",
    "fp_expecting_len_20"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum Aqav2Role)",
    43713936,
    25,
    "enum Aqav2Role",
    "fp_expecting_len_14"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct EvmRawTxAction)",
    43714064,
    25,
    "struct EvmRawTxAction",
    "fp_expecting_len_21"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct MaxLeverage)",
    43714096,
    25,
    "tuple struct MaxLeverage",
    "fp_expecting_len_24"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(struct SignValidatorSetUpdateAction)",
    43714224,
    25,
    "struct SignValidatorSetUpdateAction",
    "fp_expecting_len_35"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct AuthorizeAqav2RoleAction)",
    43714384,
    25,
    "struct AuthorizeAqav2RoleAction",
    "fp_expecting_len_31"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Locus)",
    44621840,
    25,
    "struct Locus",
    "fp_expecting_len_12"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Outcome)",
    46648480,
    25,
    "tuple struct Outcome",
    "fp_expecting_len_20"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct Hip3ApprovedUserState)",
    46648544,
    25,
    "struct Hip3ApprovedUserState",
    "fp_expecting_len_28"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct DeterministicEma)",
    46648576,
    25,
    "struct DeterministicEma",
    "fp_expecting_len_23"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct GasAuction)",
    46648672,
    25,
    "struct GasAuction",
    "fp_expecting_len_17"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct SettledOutcomeSpec)",
    46648880,
    25,
    "struct SettledOutcomeSpec",
    "fp_expecting_len_25"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct BackstopLiquidatorTokenParams)",
    46648944,
    25,
    "struct BackstopLiquidatorTokenParams",
    "fp_expecting_len_36"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Date)",
    46648976,
    25,
    "tuple struct Date",
    "fp_expecting_len_17"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(enum DexDisabledState)",
    46649008,
    25,
    "enum DexDisabledState",
    "fp_expecting_len_21"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(enum Hip3SubDeployerActionVariant)",
    46649104,
    25,
    "enum Hip3SubDeployerActionVariant",
    "fp_expecting_len_33"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Reserves)",
    46649136,
    25,
    "struct Reserves",
    "fp_expecting_len_15"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UserTokenLegState)",
    46649200,
    25,
    "struct UserTokenLegState",
    "fp_expecting_len_24"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Reserve)",
    46649296,
    25,
    "struct Reserve",
    "fp_expecting_len_14"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SignatureTracker)",
    46649424,
    25,
    "tuple struct SignatureTracker",
    "fp_expecting_len_29"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct SettledQuestionSpec)",
    46649488,
    25,
    "struct SettledQuestionSpec",
    "fp_expecting_len_26"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct ReserveIndex)",
    46649616,
    25,
    "tuple struct ReserveIndex",
    "fp_expecting_len_25"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Question)",
    46649648,
    25,
    "tuple struct Question",
    "fp_expecting_len_21"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SettledQuestion)",
    46649712,
    25,
    "tuple struct SettledQuestion",
    "fp_expecting_len_28"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityTracker)",
    46649744,
    25,
    "struct PriorityTracker",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct QuestionSpec)",
    46649776,
    25,
    "struct QuestionSpec",
    "fp_expecting_len_19"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Nonce)",
    46649872,
    25,
    "tuple struct Nonce",
    "fp_expecting_len_18"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct BackstopLiquidator)",
    46649904,
    25,
    "struct BackstopLiquidator",
    "fp_expecting_len_25"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityRateDelayParams)",
    46649968,
    25,
    "struct PriorityRateDelayParams",
    "fp_expecting_len_30"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Decibps)",
    46650000,
    25,
    "tuple struct Decibps",
    "fp_expecting_len_20"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct Hip3StarState)",
    46650032,
    25,
    "struct Hip3StarState",
    "fp_expecting_len_20"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct OutcomeSpec)",
    46650064,
    25,
    "struct OutcomeSpec",
    "fp_expecting_len_18"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct EvmUserState)",
    46650128,
    25,
    "struct EvmUserState",
    "fp_expecting_len_19"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct SettledOutcomeHistory)",
    46650160,
    25,
    "struct SettledOutcomeHistory",
    "fp_expecting_len_28"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityGasPaid)",
    46650256,
    25,
    "struct PriorityGasPaid",
    "fp_expecting_len_22"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Hip3Deployer)",
    46650320,
    25,
    "tuple struct Hip3Deployer",
    "fp_expecting_len_25"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct ReserveLegState)",
    46650384,
    25,
    "struct ReserveLegState",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct OutcomeSideSpec)",
    46650416,
    25,
    "struct OutcomeSideSpec",
    "fp_expecting_len_22"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct Hip3Schema)",
    46650544,
    25,
    "struct Hip3Schema",
    "fp_expecting_len_17"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct GossipPriorityParams)",
    46650576,
    25,
    "struct GossipPriorityParams",
    "fp_expecting_len_27"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct LocusMisc)",
    46650608,
    25,
    "struct LocusMisc",
    "fp_expecting_len_16"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PublisherVisorVersionReport)",
    46650672,
    25,
    "struct PublisherVisorVersionReport",
    "fp_expecting_len_34"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SettledOutcome)",
    46650704,
    25,
    "tuple struct SettledOutcome",
    "fp_expecting_len_27"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum Hip3BackstopLiquidatorMode)",
    46650768,
    25,
    "enum Hip3BackstopLiquidatorMode",
    "fp_expecting_len_31"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct LegMap)",
    47489056,
    25,
    "tuple struct LegMap",
    "fp_expecting_len_19"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct LatestValue)",
    47489120,
    25,
    "struct LatestValue",
    "fp_expecting_len_18"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SubDeployers)",
    47489152,
    25,
    "tuple struct SubDeployers",
    "fp_expecting_len_25"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct SetSubDeployerInput)",
    47489184,
    25,
    "struct SetSubDeployerInput",
    "fp_expecting_len_26"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigPayload)",
    47489216,
    25,
    "struct MultiSigPayload",
    "fp_expecting_len_22"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct PerpData)",
    47489344,
    25,
    "struct PerpData",
    "fp_expecting_len_15"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct MarginTableId)",
    47489536,
    25,
    "tuple struct MarginTableId",
    "fp_expecting_len_26"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct ReserveAccumulators)",
    47489600,
    25,
    "tuple struct ReserveAccumulators",
    "fp_expecting_len_32"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct MedianStreamTracker)",
    47489632,
    25,
    "struct MedianStreamTracker",
    "fp_expecting_len_26"
  ],
  [
    "orderbook",
    "visitor_expecting",
    "Visitor::expecting(enum Retracement)",
    47489664,
    25,
    "enum Retracement",
    "fp_expecting_len_16"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Spot)",
    47489728,
    25,
    "tuple struct Spot",
    "fp_expecting_len_17"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct PxEmaTracker)",
    47489920,
    25,
    "tuple struct PxEmaTracker",
    "fp_expecting_len_25"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct CUserModifyAction)",
    47489984,
    25,
    "struct CUserModifyAction",
    "fp_expecting_len_24"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct Position)",
    47490080,
    25,
    "struct Position",
    "fp_expecting_len_15"
  ],
  [
    "storage",
    "visitor_expecting",
    "Visitor::expecting(struct EvmArchiveBlock)",
    47490256,
    25,
    "struct EvmArchiveBlock",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct ReserveAccumulator)",
    47490288,
    25,
    "struct ReserveAccumulator",
    "fp_expecting_len_25"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct OraclePx)",
    47490352,
    25,
    "struct OraclePx",
    "fp_expecting_len_15"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct MidToSpotOracleEmaTracker)",
    47490416,
    25,
    "struct MidToSpotOracleEmaTracker",
    "fp_expecting_len_32"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(struct SubBuilder)",
    47490448,
    25,
    "struct SubBuilder",
    "fp_expecting_len_17"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct OracleSnapshot)",
    47490480,
    25,
    "struct OracleSnapshot",
    "fp_expecting_len_21"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UserData)",
    47490640,
    25,
    "struct UserData",
    "fp_expecting_len_15"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct SetSubDeployerInput)",
    47490736,
    25,
    "struct SetSubDeployerInput",
    "fp_expecting_len_26"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct ApproveAgentAction3)",
    47490768,
    25,
    "struct ApproveAgentAction3",
    "fp_expecting_len_26"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct SystemTxWire)",
    47490800,
    25,
    "struct SystemTxWire",
    "fp_expecting_len_19"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct CumFunding)",
    47491056,
    25,
    "struct CumFunding",
    "fp_expecting_len_17"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigAction)",
    47491088,
    25,
    "struct MultiSigAction",
    "fp_expecting_len_21"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct Oracle)",
    47491152,
    25,
    "struct Oracle",
    "fp_expecting_len_13"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(struct StartFeeTrialAction)",
    57052496,
    25,
    "struct StartFeeTrialAction",
    "fp_expecting_len_26"
  ],
  [
    "fees",
    "debug_fmt",
    "<&ValidateCrossSupportAddArgs as Debug>::fmt",
    57461792,
    590,
    "ValidateCrossSupportAddArgs",
    "RF$T"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ReferenceOracle)",
    57462448,
    25,
    "struct ReferenceOracle",
    "fp_expecting_len_22"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct ValueState)",
    57462512,
    25,
    "struct ValueState",
    "fp_expecting_len_17"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct ReserveIndex)",
    57462576,
    25,
    "tuple struct ReserveIndex",
    "fp_expecting_len_25"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Discount)",
    57462640,
    25,
    "tuple struct Discount",
    "fp_expecting_len_21"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct UniqueKeyState)",
    57462672,
    25,
    "struct UniqueKeyState",
    "fp_expecting_len_21"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(struct RawSignatureTracker)",
    57462704,
    25,
    "struct RawSignatureTracker",
    "fp_expecting_len_26"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct LatestValue)",
    57462768,
    25,
    "struct LatestValue",
    "fp_expecting_len_18"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct OracleUpdates)",
    57463056,
    25,
    "struct OracleUpdates",
    "fp_expecting_len_20"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum OracleUpdatesLabel)",
    57463088,
    25,
    "enum OracleUpdatesLabel",
    "fp_expecting_len_23"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedOutcomeNameAndDescription)",
    57463216,
    25,
    "tuple struct UnvalidatedOutcomeNameAndDescription",
    "fp_expecting_len_49"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Reserve)",
    57463312,
    25,
    "struct Reserve",
    "fp_expecting_len_14"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct RawHash)",
    57463408,
    25,
    "tuple struct RawHash",
    "fp_expecting_len_20"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct MedianStreamTracker)",
    57463440,
    25,
    "struct MedianStreamTracker",
    "fp_expecting_len_26"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(struct SubBuilder)",
    57463472,
    25,
    "struct SubBuilder",
    "fp_expecting_len_17"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UserTokenLegState)",
    57463504,
    25,
    "struct UserTokenLegState",
    "fp_expecting_len_24"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ReferenceOracleKey::Perp)",
    57463536,
    25,
    "tuple variant ReferenceOracleKey::Perp",
    "fp_expecting_len_38"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct BackstopLiquidator)",
    57463632,
    25,
    "struct BackstopLiquidator",
    "fp_expecting_len_25"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct ReserveLegState)",
    57463664,
    25,
    "struct ReserveLegState",
    "fp_expecting_len_22"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Share)",
    57463696,
    25,
    "tuple struct Share",
    "fp_expecting_len_18"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct BolePool)",
    57463728,
    25,
    "struct BolePool",
    "fp_expecting_len_15"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct BackstopLiquidatorTokenParams)",
    57463888,
    25,
    "struct BackstopLiquidatorTokenParams",
    "fp_expecting_len_36"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Reserves)",
    57463952,
    25,
    "struct Reserves",
    "fp_expecting_len_15"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct ActionTracker)",
    57464080,
    25,
    "struct ActionTracker",
    "fp_expecting_len_20"
  ],
  [
    "fees",
    "debug_fmt",
    "Discount::fmt",
    57751936,
    293,
    "Discount",
    "Discount"
  ],
  [
    "orderbook",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Oid)",
    59618976,
    25,
    "tuple struct Oid",
    "fp_expecting_len_16"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct MidToSpotOracleEmaTracker)",
    59619328,
    25,
    "struct MidToSpotOracleEmaTracker",
    "fp_expecting_len_32"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Perp)",
    59619648,
    25,
    "tuple struct Perp",
    "fp_expecting_len_17"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct OraclePx)",
    59619840,
    25,
    "struct OraclePx",
    "fp_expecting_len_15"
  ],
  [
    "orderbook",
    "visitor_expecting",
    "Visitor::expecting(struct Half)",
    59619968,
    25,
    "struct Half",
    "fp_expecting_len_11"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct MarginTierSerde)",
    59620096,
    25,
    "struct MarginTierSerde",
    "fp_expecting_len_22"
  ],
  [
    "orderbook",
    "visitor_expecting",
    "Visitor::expecting(enum Retracement)",
    59620288,
    25,
    "enum Retracement",
    "fp_expecting_len_16"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct OracleSnapshot)",
    59620416,
    25,
    "struct OracleSnapshot",
    "fp_expecting_len_21"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct MarginTableSerde)",
    59620480,
    25,
    "struct MarginTableSerde",
    "fp_expecting_len_23"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct Oracle)",
    59620576,
    25,
    "struct Oracle",
    "fp_expecting_len_13"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UnvalidatedAnnotation)",
    62723040,
    25,
    "struct UnvalidatedAnnotation",
    "fp_expecting_len_28"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigAction)",
    62731936,
    25,
    "struct MultiSigAction",
    "fp_expecting_len_21"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigPayload)",
    62731968,
    25,
    "struct MultiSigPayload",
    "fp_expecting_len_22"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SetGlobalAction)",
    62732384,
    25,
    "struct SetGlobalAction",
    "fp_expecting_len_22"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UpdateUserLeverageAction)",
    62773488,
    25,
    "struct UpdateUserLeverageAction",
    "fp_expecting_len_31"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ScalarUpdates)",
    62780096,
    25,
    "struct ScalarUpdates",
    "fp_expecting_len_20"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct TopUpStrictIsolatedMarginAction)",
    62782096,
    25,
    "struct TopUpStrictIsolatedMarginAction",
    "fp_expecting_len_38"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ValidatorL1UpdateReferenceOracleAction)",
    62787008,
    25,
    "struct ValidatorL1UpdateReferenceOracleAction",
    "fp_expecting_len_45"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct DelayedAction)",
    63229568,
    25,
    "struct DelayedAction",
    "fp_expecting_len_20"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct SettledOutcomeSpec)",
    63229776,
    25,
    "struct SettledOutcomeSpec",
    "fp_expecting_len_25"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SettledOutcome)",
    63229808,
    25,
    "tuple struct SettledOutcome",
    "fp_expecting_len_27"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigTracker)",
    63229840,
    25,
    "struct MultiSigTracker",
    "fp_expecting_len_22"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigSigners)",
    63229872,
    25,
    "struct MultiSigSigners",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum OutcomeSubDeployerActionVariant)",
    63229904,
    25,
    "enum OutcomeSubDeployerActionVariant",
    "fp_expecting_len_36"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PublisherVisorVersionReport)",
    63229936,
    25,
    "struct PublisherVisorVersionReport",
    "fp_expecting_len_34"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct PortfolioMarginReturns)",
    63229968,
    25,
    "tuple struct PortfolioMarginReturns",
    "fp_expecting_len_35"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigVecData)",
    63230064,
    25,
    "struct MultiSigVecData",
    "fp_expecting_len_22"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct ExtraAgent)",
    63230096,
    25,
    "struct ExtraAgent",
    "fp_expecting_len_17"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct GasAuction)",
    63230192,
    25,
    "struct GasAuction",
    "fp_expecting_len_17"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Question)",
    63230384,
    25,
    "tuple struct Question",
    "fp_expecting_len_21"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityRateDelayParams)",
    63230416,
    25,
    "struct PriorityRateDelayParams",
    "fp_expecting_len_30"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct EvmUserState)",
    63230480,
    25,
    "struct EvmUserState",
    "fp_expecting_len_19"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(struct TokenGenesis)",
    63230544,
    25,
    "struct TokenGenesis",
    "fp_expecting_len_19"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct AgentTracker)",
    63230576,
    25,
    "struct AgentTracker",
    "fp_expecting_len_19"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct EvmContract)",
    63230608,
    25,
    "struct EvmContract",
    "fp_expecting_len_18"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct SettledQuestionSpec)",
    63230768,
    25,
    "struct SettledQuestionSpec",
    "fp_expecting_len_26"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct QuestionSpec)",
    63230800,
    25,
    "struct QuestionSpec",
    "fp_expecting_len_19"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityTracker)",
    63230864,
    25,
    "struct PriorityTracker",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Outcome)",
    63230896,
    25,
    "tuple struct Outcome",
    "fp_expecting_len_20"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct DelayedActionId)",
    63230928,
    25,
    "struct DelayedActionId",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct OutcomeSideSpec)",
    63230960,
    25,
    "struct OutcomeSideSpec",
    "fp_expecting_len_22"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityGasPaid)",
    63230992,
    25,
    "struct PriorityGasPaid",
    "fp_expecting_len_22"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct GossipPriorityParams)",
    63231088,
    25,
    "struct GossipPriorityParams",
    "fp_expecting_len_27"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(enum DelayedActionBroadcaster)",
    63231120,
    25,
    "enum DelayedActionBroadcaster",
    "fp_expecting_len_29"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum MarginMode)",
    63231184,
    25,
    "enum MarginMode",
    "fp_expecting_len_15"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct SettledOutcomeHistory)",
    63231248,
    25,
    "struct SettledOutcomeHistory",
    "fp_expecting_len_28"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UserTokenState)",
    63231344,
    25,
    "struct UserTokenState",
    "fp_expecting_len_21"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UserBalance)",
    63231376,
    25,
    "struct UserBalance",
    "fp_expecting_len_18"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct OutcomeSpec)",
    63231408,
    25,
    "struct OutcomeSpec",
    "fp_expecting_len_18"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(enum GrowthMode)",
    63231440,
    25,
    "enum GrowthMode",
    "fp_expecting_len_15"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct TokenId)",
    63231504,
    25,
    "tuple struct TokenId",
    "fp_expecting_len_20"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Annotation)",
    63231536,
    25,
    "struct Annotation",
    "fp_expecting_len_17"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(enum QuoteTokenStatus)",
    63231568,
    25,
    "enum QuoteTokenStatus",
    "fp_expecting_len_21"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Aqav2DailyInterestRecord)",
    63231600,
    25,
    "struct Aqav2DailyInterestRecord",
    "fp_expecting_len_31"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct DeployerState)",
    63231632,
    25,
    "struct DeployerState",
    "fp_expecting_len_20"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct LocusMisc)",
    63231664,
    25,
    "struct LocusMisc",
    "fp_expecting_len_16"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct DeterministicEma)",
    63231696,
    25,
    "struct DeterministicEma",
    "fp_expecting_len_23"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct ActionDelayer)",
    63231728,
    25,
    "struct ActionDelayer",
    "fp_expecting_len_20"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct OutcomeTracker)",
    63231760,
    25,
    "struct OutcomeTracker",
    "fp_expecting_len_21"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct MainAgent)",
    63231792,
    25,
    "struct MainAgent",
    "fp_expecting_len_16"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SettledQuestion)",
    63231952,
    25,
    "tuple struct SettledQuestion",
    "fp_expecting_len_28"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Locus)",
    63232016,
    25,
    "struct Locus",
    "fp_expecting_len_12"
  ],
  [
    "foundation",
    "debug_fmt",
    "<&base::Time as Debug>::fmt",
    64299872,
    296,
    "Time",
    "RF$T"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum BoleOperation)",
    64301312,
    25,
    "enum BoleOperation",
    "fp_expecting_len_18"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(unit struct AgentEnableDexAbstractionAction)",
    66144176,
    25,
    "unit struct AgentEnableDexAbstractionAction",
    "fp_expecting_len_43"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(unit struct NoopAction)",
    66144208,
    25,
    "unit struct NoopAction",
    "fp_expecting_len_22"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(tuple struct L1Hash)",
    68970896,
    25,
    "tuple struct L1Hash",
    "fp_expecting_len_19"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct AgentSetAbstractionAction)",
    69200816,
    25,
    "struct AgentSetAbstractionAction",
    "fp_expecting_len_32"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct L1ValidatorVoteBridgeDepositAction)",
    69205168,
    25,
    "struct L1ValidatorVoteBridgeDepositAction",
    "fp_expecting_len_41"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Decibps)",
    69373648,
    25,
    "tuple struct Decibps",
    "fp_expecting_len_20"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SystemNonce)",
    69373744,
    25,
    "tuple struct SystemNonce",
    "fp_expecting_len_24"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct LegMap)",
    69374112,
    25,
    "tuple struct LegMap",
    "fp_expecting_len_19"
  ],
  [
    "abci",
    "visitor_expecting",
    "Visitor::expecting(tuple struct L1TxHash)",
    69374304,
    25,
    "tuple struct L1TxHash",
    "fp_expecting_len_21"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum ReferenceOracleMode)",
    69374336,
    25,
    "enum ReferenceOracleMode",
    "fp_expecting_len_24"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ReferenceOracleConfigChange)",
    69374368,
    25,
    "struct ReferenceOracleConfigChange",
    "fp_expecting_len_34"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ReferenceOracleConfigs)",
    69374400,
    25,
    "struct ReferenceOracleConfigs",
    "fp_expecting_len_29"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct ReserveAccumulators)",
    69374432,
    25,
    "tuple struct ReserveAccumulators",
    "fp_expecting_len_32"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct PerpCoin)",
    69374560,
    25,
    "tuple struct PerpCoin",
    "fp_expecting_len_21"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Address)",
    69374736,
    25,
    "tuple struct Address",
    "fp_expecting_len_20"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct TokenName)",
    69374768,
    25,
    "tuple struct TokenName",
    "fp_expecting_len_22"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct variant Leverage::Isolated)",
    69375040,
    25,
    "struct variant Leverage::Isolated",
    "fp_expecting_len_33"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Broadcaster)",
    69375072,
    25,
    "tuple struct Broadcaster",
    "fp_expecting_len_24"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ReferenceOracleConfig)",
    69375168,
    25,
    "struct ReferenceOracleConfig",
    "fp_expecting_len_28"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct BucketLimits)",
    69375440,
    25,
    "struct BucketLimits",
    "fp_expecting_len_19"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct BucketCounter)",
    69375856,
    25,
    "struct BucketCounter",
    "fp_expecting_len_20"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Token)",
    69375952,
    25,
    "tuple struct Token",
    "fp_expecting_len_18"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct User)",
    69376048,
    25,
    "tuple struct User",
    "fp_expecting_len_17"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(tuple struct PriorityRate)",
    69376080,
    25,
    "tuple struct PriorityRate",
    "fp_expecting_len_25"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum ReferenceOracleScalar)",
    69376176,
    25,
    "enum ReferenceOracleScalar",
    "fp_expecting_len_26"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct ReserveAccumulator)",
    69376208,
    25,
    "struct ReserveAccumulator",
    "fp_expecting_len_25"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct Context)",
    69376272,
    25,
    "struct Context",
    "fp_expecting_len_14"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct EvmRawTxAction)",
    71637840,
    25,
    "struct EvmRawTxAction",
    "fp_expecting_len_21"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct CUserModifyAction)",
    71650304,
    25,
    "struct CUserModifyAction",
    "fp_expecting_len_24"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct ApproveAgentAction3)",
    71656208,
    25,
    "struct ApproveAgentAction3",
    "fp_expecting_len_26"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct OutcomeDeployAction)",
    71656240,
    25,
    "struct OutcomeDeployAction",
    "fp_expecting_len_26"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemSendAssetAction)",
    71681040,
    25,
    "struct SystemSendAssetAction",
    "fp_expecting_len_28"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(struct SubAccountModifyAction)",
    71683712,
    25,
    "struct SubAccountModifyAction",
    "fp_expecting_len_29"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct UserDexAbstractionAction)",
    71701296,
    25,
    "struct UserDexAbstractionAction",
    "fp_expecting_len_31"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct UserPortfolioMarginAction)",
    71703856,
    25,
    "struct UserPortfolioMarginAction",
    "fp_expecting_len_32"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(struct SignValidatorSetUpdateAction)",
    71715504,
    25,
    "struct SignValidatorSetUpdateAction",
    "fp_expecting_len_35"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemUsdClassTransferAction)",
    71715536,
    25,
    "struct SystemUsdClassTransferAction",
    "fp_expecting_len_35"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct ValidatorSignWithdrawalAction)",
    71716112,
    25,
    "struct ValidatorSignWithdrawalAction",
    "fp_expecting_len_36"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemApproveBuilderFeeAction)",
    71716368,
    25,
    "struct SystemApproveBuilderFeeAction",
    "fp_expecting_len_36"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct DeployerSendToEvmForFrozenUserAction)",
    71725248,
    25,
    "struct DeployerSendToEvmForFrozenUserAction",
    "fp_expecting_len_43"
  ],
  [
    "risk",
    "debug_fmt",
    "<&&Position as Debug>::fmt",
    72203312,
    191,
    "Position",
    "RF$T"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(enum EventType)",
    72204240,
    25,
    "enum EventType",
    "fp_expecting_len_14"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum UnvalidatedTemplateRole)",
    72204272,
    25,
    "enum UnvalidatedTemplateRole",
    "fp_expecting_len_28"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant OutcomeDeployOperation::ChangeQuestionDescription)",
    72204304,
    25,
    "struct variant OutcomeDeployOperation::ChangeQuestionDescription",
    "fp_expecting_len_64"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct PerpData)",
    72204336,
    25,
    "struct PerpData",
    "fp_expecting_len_15"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SettleOutcomeArgs)",
    72204368,
    25,
    "struct SettleOutcomeArgs",
    "fp_expecting_len_24"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(tuple struct DestinationChainId)",
    72204400,
    25,
    "tuple struct DestinationChainId",
    "fp_expecting_len_31"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(enum DexDisabledState)",
    72204432,
    25,
    "enum DexDisabledState",
    "fp_expecting_len_21"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant UnvalidatedTemplateRole::StandaloneOutcome)",
    72204496,
    25,
    "struct variant UnvalidatedTemplateRole::StandaloneOutcome",
    "fp_expecting_len_57"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant TemplateRole::QuestionOutcome)",
    72204592,
    25,
    "struct variant TemplateRole::QuestionOutcome",
    "fp_expecting_len_44"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Hip3Deployer)",
    72204624,
    25,
    "tuple struct Hip3Deployer",
    "fp_expecting_len_25"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UnvalidatedTemplateInstance)",
    72204688,
    25,
    "struct UnvalidatedTemplateInstance",
    "fp_expecting_len_34"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum Hip3CrossMarginTradingMode)",
    72204784,
    25,
    "enum Hip3CrossMarginTradingMode",
    "fp_expecting_len_31"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Clearinghouses)",
    72204816,
    25,
    "tuple struct Clearinghouses",
    "fp_expecting_len_27"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(enum Hip3SubDeployerActionVariant)",
    72204880,
    25,
    "enum Hip3SubDeployerActionVariant",
    "fp_expecting_len_33"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SignatureTracker)",
    72204912,
    25,
    "tuple struct SignatureTracker",
    "fp_expecting_len_29"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct DestinationAndUsd)",
    72204976,
    25,
    "struct DestinationAndUsd",
    "fp_expecting_len_24"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct UserAndUsd)",
    72205008,
    25,
    "struct UserAndUsd",
    "fp_expecting_len_17"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterTemplateGroupArgs)",
    72205264,
    25,
    "struct RegisterTemplateGroupArgs",
    "fp_expecting_len_32"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct Hip3ApprovedUserState)",
    72205296,
    25,
    "struct Hip3ApprovedUserState",
    "fp_expecting_len_28"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedKeyword)",
    72205360,
    25,
    "tuple struct UnvalidatedKeyword",
    "fp_expecting_len_31"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedKeywordToValue)",
    72205424,
    25,
    "tuple struct UnvalidatedKeywordToValue",
    "fp_expecting_len_38"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UserData)",
    72205456,
    25,
    "struct UserData",
    "fp_expecting_len_15"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct RawRateCurve)",
    72205680,
    25,
    "struct RawRateCurve",
    "fp_expecting_len_19"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct SignedAuthorizationWire)",
    72205712,
    25,
    "struct SignedAuthorizationWire",
    "fp_expecting_len_30"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant OutcomeDeployOperation::RegisterAndAssociateNamedOutcome)",
    72205744,
    25,
    "struct variant OutcomeDeployOperation::RegisterAndAssociateNamedOutcome",
    "fp_expecting_len_71"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct TemplateId)",
    72205808,
    25,
    "tuple struct TemplateId",
    "fp_expecting_len_23"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant UsdcRouting::PreferCctp)",
    72205872,
    25,
    "struct variant UsdcRouting::PreferCctp",
    "fp_expecting_len_38"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct FundingTracker)",
    72205904,
    25,
    "struct FundingTracker",
    "fp_expecting_len_21"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct SealedHeaderWire)",
    72205936,
    25,
    "struct SealedHeaderWire",
    "fp_expecting_len_23"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum UsdcRouting)",
    72206032,
    25,
    "enum UsdcRouting",
    "fp_expecting_len_16"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct TemplateTracker)",
    72206064,
    25,
    "struct TemplateTracker",
    "fp_expecting_len_22"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterTokensAndQuestionArgs)",
    72206096,
    25,
    "struct RegisterTokensAndQuestionArgs",
    "fp_expecting_len_36"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct Position)",
    72206128,
    25,
    "struct Position",
    "fp_expecting_len_15"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum Hip3BackstopLiquidatorMode)",
    72206160,
    25,
    "enum Hip3BackstopLiquidatorMode",
    "fp_expecting_len_31"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant OutcomeDeployOperation::RegisterQuestionFromTemplate)",
    72206224,
    25,
    "struct variant OutcomeDeployOperation::RegisterQuestionFromTemplate",
    "fp_expecting_len_67"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityDequeEntry)",
    72206256,
    25,
    "struct PriorityDequeEntry",
    "fp_expecting_len_25"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UserStates)",
    72206288,
    25,
    "struct UserStates",
    "fp_expecting_len_17"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct Hip3Schema)",
    72206320,
    25,
    "struct Hip3Schema",
    "fp_expecting_len_17"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityKey)",
    72206416,
    25,
    "struct PriorityKey",
    "fp_expecting_len_18"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterTemplateArgs)",
    72206448,
    25,
    "struct RegisterTemplateArgs",
    "fp_expecting_len_27"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterTokensAndOutcomeArgs)",
    72206512,
    25,
    "struct RegisterTokensAndOutcomeArgs",
    "fp_expecting_len_35"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct RateCurve)",
    72206544,
    25,
    "struct RateCurve",
    "fp_expecting_len_16"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct MaxLeverage)",
    72206608,
    25,
    "tuple struct MaxLeverage",
    "fp_expecting_len_24"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SettleQuestionArgs)",
    72206832,
    25,
    "struct SettleQuestionArgs",
    "fp_expecting_len_25"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(struct Ownership)",
    72206896,
    25,
    "struct Ownership",
    "fp_expecting_len_16"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct DepositVoteStats)",
    72206960,
    25,
    "struct DepositVoteStats",
    "fp_expecting_len_23"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant UnvalidatedTemplateRole::QuestionOutcome)",
    72207024,
    25,
    "struct variant UnvalidatedTemplateRole::QuestionOutcome",
    "fp_expecting_len_55"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct FinishedDeposit)",
    72207056,
    25,
    "struct FinishedDeposit",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant TemplateRole::StandaloneOutcome)",
    72207088,
    25,
    "struct variant TemplateRole::StandaloneOutcome",
    "fp_expecting_len_46"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedKeywordToHint)",
    72207120,
    25,
    "tuple struct UnvalidatedKeywordToHint",
    "fp_expecting_len_37"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Nonce)",
    72207152,
    25,
    "tuple struct Nonce",
    "fp_expecting_len_18"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct CumFunding)",
    72207184,
    25,
    "struct CumFunding",
    "fp_expecting_len_17"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum TemplateRole)",
    72207248,
    25,
    "enum TemplateRole",
    "fp_expecting_len_17"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct Hip3StarState)",
    72207280,
    25,
    "struct Hip3StarState",
    "fp_expecting_len_20"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct MarginTableId)",
    72207344,
    25,
    "tuple struct MarginTableId",
    "fp_expecting_len_26"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(struct variant VaultRelationship::Parent)",
    72207376,
    25,
    "struct variant VaultRelationship::Parent",
    "fp_expecting_len_40"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UnvalidatedNamedOutcomeTemplateInstance)",
    72207440,
    25,
    "struct UnvalidatedNamedOutcomeTemplateInstance",
    "fp_expecting_len_46"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct UserAndNonce)",
    72207504,
    25,
    "struct UserAndNonce",
    "fp_expecting_len_19"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Template)",
    72207568,
    25,
    "struct Template",
    "fp_expecting_len_15"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(struct VoteGlobalVaultModification)",
    72207600,
    25,
    "struct VoteGlobalVaultModification",
    "fp_expecting_len_34"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant OutcomeDeployOperation::ChangeOutcomeDescription)",
    72207632,
    25,
    "struct variant OutcomeDeployOperation::ChangeOutcomeDescription",
    "fp_expecting_len_63"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum Hint)",
    72207696,
    25,
    "enum Hint",
    "fp_expecting_len_09"
  ],
  [
    "foundation",
    "debug_fmt",
    "base::Time::fmt",
    72243952,
    293,
    "Time",
    "Time"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedVec)",
    72523872,
    25,
    "tuple struct UnvalidatedVec",
    "fp_expecting_len_27"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedMap)",
    72523904,
    25,
    "tuple struct UnvalidatedMap",
    "fp_expecting_len_27"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedCollection)",
    72523968,
    25,
    "tuple struct UnvalidatedCollection",
    "fp_expecting_len_34"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Date)",
    72524000,
    25,
    "tuple struct Date",
    "fp_expecting_len_17"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedString)",
    72524064,
    25,
    "tuple struct UnvalidatedString",
    "fp_expecting_len_30"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct PxEmaTracker)",
    72524128,
    25,
    "tuple struct PxEmaTracker",
    "fp_expecting_len_25"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Spot)",
    72524160,
    25,
    "tuple struct Spot",
    "fp_expecting_len_17"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedSet)",
    72524256,
    25,
    "tuple struct UnvalidatedSet",
    "fp_expecting_len_27"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct LiquidateAction)",
    73934688,
    25,
    "struct LiquidateAction",
    "fp_expecting_len_22"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemBoleAction)",
    73943056,
    25,
    "struct SystemBoleAction",
    "fp_expecting_len_23"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterAssetRequest)",
    73978160,
    25,
    "struct RegisterAssetRequest",
    "fp_expecting_len_27"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct AgentSendAssetAction)",
    74001440,
    25,
    "struct AgentSendAssetAction",
    "fp_expecting_len_27"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemSpotSendAction)",
    74001504,
    25,
    "struct SystemSpotSendAction",
    "fp_expecting_len_27"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterReferrerAction)",
    74008144,
    25,
    "struct RegisterReferrerAction",
    "fp_expecting_len_29"
  ],
  [
    "orderbook",
    "visitor_expecting",
    "Visitor::expecting(struct TrailingStopOrderAction)",
    74013600,
    25,
    "struct TrailingStopOrderAction",
    "fp_expecting_len_30"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct AuthorizeAqav2RoleAction)",
    74013984,
    25,
    "struct AuthorizeAqav2RoleAction",
    "fp_expecting_len_31"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct FinalizeEvmContractAction)",
    74017232,
    25,
    "struct FinalizeEvmContractAction",
    "fp_expecting_len_32"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(struct TestnetReassessFeesAction)",
    74017264,
    25,
    "struct TestnetReassessFeesAction",
    "fp_expecting_len_32"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct Hip3LiquidatorTransferAction)",
    74020560,
    25,
    "struct Hip3LiquidatorTransferAction",
    "fp_expecting_len_35"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::BackstopLiquidatorTokenParams)",
    74307760,
    25,
    "struct variant SetBole::BackstopLiquidatorTokenParams",
    "fp_expecting_len_53"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Unvalidated)",
    74308016,
    25,
    "tuple struct Unvalidated",
    "fp_expecting_len_24"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(enum GasAuctionChange)",
    74308048,
    25,
    "enum GasAuctionChange",
    "fp_expecting_len_21"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexOpenInterestCap)",
    74308112,
    25,
    "struct variant VoteGlobalAction::SetPerpDexOpenInterestCap",
    "fp_expecting_len_58"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetCoreWriterActionEnabled)",
    74308144,
    25,
    "struct variant VoteGlobalAction::SetCoreWriterActionEnabled",
    "fp_expecting_len_59"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct EvmEscrowLimits)",
    74308176,
    25,
    "struct EvmEscrowLimits",
    "fp_expecting_len_22"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexDailyPxRange)",
    74308208,
    25,
    "struct variant VoteGlobalAction::SetPerpDexDailyPxRange",
    "fp_expecting_len_55"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetOutcomeFeeScale)",
    74308240,
    25,
    "struct variant VoteGlobalAction::SetOutcomeFeeScale",
    "fp_expecting_len_51"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant ValidatorL1VoteAction::ModifyAqav2)",
    74308272,
    25,
    "struct variant ValidatorL1VoteAction::ModifyAqav2",
    "fp_expecting_len_49"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::Adl)",
    74308304,
    25,
    "struct variant SetBole::Adl",
    "fp_expecting_len_27"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::HaltPerpTrading)",
    74308336,
    25,
    "struct variant VoteGlobalAction::HaltPerpTrading",
    "fp_expecting_len_48"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetL1HashAdditionalRequirements)",
    74308464,
    25,
    "struct variant VoteGlobalAction::SetL1HashAdditionalRequirements",
    "fp_expecting_len_64"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::TestnetAction)",
    74308496,
    25,
    "struct variant SetBole::TestnetAction",
    "fp_expecting_len_37"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::UserIsUnrewarded)",
    74308528,
    25,
    "tuple variant VoteGlobalAction::UserIsUnrewarded",
    "fp_expecting_len_48"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetHardPolicy)",
    74308592,
    25,
    "struct variant VoteGlobalAction::SetHardPolicy",
    "fp_expecting_len_46"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::ResetIndex)",
    74308720,
    25,
    "struct variant SetBole::ResetIndex",
    "fp_expecting_len_34"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::RateLimit)",
    74308752,
    25,
    "struct variant SetBole::RateLimit",
    "fp_expecting_len_33"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SubDeployers)",
    74308784,
    25,
    "tuple struct SubDeployers",
    "fp_expecting_len_25"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UnvalidatedReferenceOracleConfigChange)",
    74308816,
    25,
    "struct UnvalidatedReferenceOracleConfigChange",
    "fp_expecting_len_45"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ValidatorL1VoteAction::QuarantineUser)",
    74308880,
    25,
    "tuple variant ValidatorL1VoteAction::QuarantineUser",
    "fp_expecting_len_51"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::QuarantineUser)",
    74309040,
    25,
    "tuple variant VoteGlobalAction::QuarantineUser",
    "fp_expecting_len_46"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetUsdcRouting::PreferCctp)",
    74309072,
    25,
    "struct variant SetUsdcRouting::PreferCctp",
    "fp_expecting_len_41"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetEvmBlockDuration)",
    74309136,
    25,
    "struct variant VoteGlobalAction::SetEvmBlockDuration",
    "fp_expecting_len_52"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetOutcomeConstants)",
    74309168,
    25,
    "struct variant VoteGlobalAction::SetOutcomeConstants",
    "fp_expecting_len_52"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::ModifyNonCirculatingSupply)",
    74309200,
    25,
    "struct variant VoteGlobalAction::ModifyNonCirculatingSupply",
    "fp_expecting_len_59"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetAqav2InterestEnabled)",
    74309232,
    25,
    "struct variant VoteGlobalAction::SetAqav2InterestEnabled",
    "fp_expecting_len_56"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::CancelUserOrders)",
    74309264,
    25,
    "tuple variant VoteGlobalAction::CancelUserOrders",
    "fp_expecting_len_48"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ValidatorL1VoteAction::CanonicalTokenDeployer)",
    74309296,
    25,
    "tuple variant ValidatorL1VoteAction::CanonicalTokenDeployer",
    "fp_expecting_len_59"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct BoleAction)",
    74309328,
    25,
    "struct BoleAction",
    "fp_expecting_len_17"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct AssetWire)",
    74309360,
    25,
    "tuple struct AssetWire",
    "fp_expecting_len_22"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::DeployGasAuctionChange)",
    74309424,
    25,
    "tuple variant VoteGlobalAction::DeployGasAuctionChange",
    "fp_expecting_len_54"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::ModifyBroadcaster)",
    74309456,
    25,
    "tuple variant VoteGlobalAction::ModifyBroadcaster",
    "fp_expecting_len_49"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::ModifyReferrer)",
    74309488,
    25,
    "struct variant VoteGlobalAction::ModifyReferrer",
    "fp_expecting_len_47"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::SetMaxOiPerSecond)",
    74309520,
    25,
    "tuple variant VoteGlobalAction::SetMaxOiPerSecond",
    "fp_expecting_len_49"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetReferenceOracleConfig)",
    74309552,
    25,
    "struct variant VoteGlobalAction::SetReferenceOracleConfig",
    "fp_expecting_len_57"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct SetSubDeployerInput)",
    74309584,
    25,
    "struct SetSubDeployerInput",
    "fp_expecting_len_26"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct SetSubDeployerInput)",
    74309616,
    25,
    "struct SetSubDeployerInput",
    "fp_expecting_len_26"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum Aqav2Role)",
    74309648,
    25,
    "enum Aqav2Role",
    "fp_expecting_len_14"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration)",
    74309680,
    25,
    "struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration",
    "fp_expecting_len_68"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ValidatorL1VoteAction::DisablePerpDex)",
    74309712,
    25,
    "tuple variant ValidatorL1VoteAction::DisablePerpDex",
    "fp_expecting_len_51"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetEvmPrecompileEnabled)",
    74309776,
    25,
    "struct variant VoteGlobalAction::SetEvmPrecompileEnabled",
    "fp_expecting_len_56"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetHip3BackstopLiquidatorParams)",
    74309808,
    25,
    "struct variant VoteGlobalAction::SetHip3BackstopLiquidatorParams",
    "fp_expecting_len_64"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexTransferLimits)",
    74309840,
    25,
    "struct variant VoteGlobalAction::SetPerpDexTransferLimits",
    "fp_expecting_len_57"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::UserCanLiquidate)",
    74309904,
    25,
    "tuple variant VoteGlobalAction::UserCanLiquidate",
    "fp_expecting_len_48"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(enum GasAuctionName)",
    74309936,
    25,
    "enum GasAuctionName",
    "fp_expecting_len_19"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::EnableQuoteToken)",
    74309968,
    25,
    "struct variant VoteGlobalAction::EnableQuoteToken",
    "fp_expecting_len_49"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterAssetRequest2)",
    74310000,
    25,
    "struct RegisterAssetRequest2",
    "fp_expecting_len_28"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetUsdcEvmContract::Link)",
    74310032,
    25,
    "struct variant SetUsdcEvmContract::Link",
    "fp_expecting_len_39"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Boms)",
    74310128,
    25,
    "tuple struct Boms",
    "fp_expecting_len_17"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct RawMarginTier)",
    74310224,
    25,
    "struct RawMarginTier",
    "fp_expecting_len_20"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct RawMarginTable)",
    74310256,
    25,
    "struct RawMarginTable",
    "fp_expecting_len_21"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetReserveAccumulator)",
    74310288,
    25,
    "struct variant VoteGlobalAction::SetReserveAccumulator",
    "fp_expecting_len_54"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexOpenInterestSzCapPerPerp)",
    74310320,
    25,
    "struct variant VoteGlobalAction::SetPerpDexOpenInterestSzCapPerPerp",
    "fp_expecting_len_67"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(enum SignatureTrackerName)",
    74310416,
    25,
    "enum SignatureTrackerName",
    "fp_expecting_len_25"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::Reserve)",
    74310448,
    25,
    "struct variant SetBole::Reserve",
    "fp_expecting_len_31"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct GasAuctionChangeParams)",
    74310480,
    25,
    "struct GasAuctionChangeParams",
    "fp_expecting_len_29"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexMaxNUsersWithPositions)",
    74310512,
    25,
    "struct variant VoteGlobalAction::SetPerpDexMaxNUsersWithPositions",
    "fp_expecting_len_65"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct NewPriorityRateDelayParams)",
    74310576,
    25,
    "struct NewPriorityRateDelayParams",
    "fp_expecting_len_33"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ValidatorL1VoteAction::AllowHip3GrowthMode)",
    74310640,
    25,
    "tuple variant ValidatorL1VoteAction::AllowHip3GrowthMode",
    "fp_expecting_len_56"
  ],
  [
    "assets",
    "debug_fmt",
    "<&Spot as Debug>::fmt",
    81375392,
    296,
    "Spot",
    "RF$T"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct MainAgent)",
    81379040,
    25,
    "struct MainAgent",
    "fp_expecting_len_16"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ReferenceOracleConfigs)",
    81379200,
    25,
    "struct ReferenceOracleConfigs",
    "fp_expecting_len_29"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct ExtraAgent)",
    81379232,
    25,
    "struct ExtraAgent",
    "fp_expecting_len_17"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct QuestionSpec)",
    81379264,
    25,
    "struct QuestionSpec",
    "fp_expecting_len_19"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum OutcomeSubDeployerActionVariant)",
    81379296,
    25,
    "enum OutcomeSubDeployerActionVariant",
    "fp_expecting_len_36"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct PortfolioMarginReturns)",
    81379328,
    25,
    "tuple struct PortfolioMarginReturns",
    "fp_expecting_len_35"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct Context)",
    81379392,
    25,
    "struct Context",
    "fp_expecting_len_14"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Question)",
    81379424,
    25,
    "tuple struct Question",
    "fp_expecting_len_21"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Spot)",
    81379664,
    25,
    "tuple struct Spot",
    "fp_expecting_len_17"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(struct variant VaultRelationship::Parent)",
    81379696,
    25,
    "struct variant VaultRelationship::Parent",
    "fp_expecting_len_40"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct OutcomeSpec)",
    81379760,
    25,
    "struct OutcomeSpec",
    "fp_expecting_len_18"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SettledQuestion)",
    81379792,
    25,
    "tuple struct SettledQuestion",
    "fp_expecting_len_28"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Outcome)",
    81379824,
    25,
    "tuple struct Outcome",
    "fp_expecting_len_20"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct SettledOutcomeSpec)",
    81379984,
    25,
    "struct SettledOutcomeSpec",
    "fp_expecting_len_25"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(struct TokenGenesis)",
    81380016,
    25,
    "struct TokenGenesis",
    "fp_expecting_len_19"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Nonce)",
    81380080,
    25,
    "tuple struct Nonce",
    "fp_expecting_len_18"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct DeployerState)",
    81380144,
    25,
    "struct DeployerState",
    "fp_expecting_len_20"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct MarginTableSerde)",
    81380240,
    25,
    "struct MarginTableSerde",
    "fp_expecting_len_23"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(struct Ownership)",
    81380304,
    25,
    "struct Ownership",
    "fp_expecting_len_16"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct TokenName)",
    81380400,
    25,
    "tuple struct TokenName",
    "fp_expecting_len_22"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct AgentTracker)",
    81380464,
    25,
    "struct AgentTracker",
    "fp_expecting_len_19"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Token)",
    81380496,
    25,
    "tuple struct Token",
    "fp_expecting_len_18"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UserBalance)",
    81380560,
    25,
    "struct UserBalance",
    "fp_expecting_len_18"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct SettledQuestionSpec)",
    81380720,
    25,
    "struct SettledQuestionSpec",
    "fp_expecting_len_26"
  ],
  [
    "abci",
    "visitor_expecting",
    "Visitor::expecting(tuple struct L1TxHash)",
    81380912,
    25,
    "tuple struct L1TxHash",
    "fp_expecting_len_21"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SystemNonce)",
    81380944,
    25,
    "tuple struct SystemNonce",
    "fp_expecting_len_24"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum ReferenceOracleMode)",
    81381008,
    25,
    "enum ReferenceOracleMode",
    "fp_expecting_len_24"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ReferenceOracleConfigChange)",
    81381040,
    25,
    "struct ReferenceOracleConfigChange",
    "fp_expecting_len_34"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct MarginTierSerde)",
    81381072,
    25,
    "struct MarginTierSerde",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SettledOutcome)",
    81381104,
    25,
    "tuple struct SettledOutcome",
    "fp_expecting_len_27"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct DelayedActionId)",
    81381136,
    25,
    "struct DelayedActionId",
    "fp_expecting_len_22"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct PerpCoin)",
    81381344,
    25,
    "tuple struct PerpCoin",
    "fp_expecting_len_21"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct DelayedAction)",
    81381376,
    25,
    "struct DelayedAction",
    "fp_expecting_len_20"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum ReferenceOracleScalar)",
    81381472,
    25,
    "enum ReferenceOracleScalar",
    "fp_expecting_len_26"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigAction)",
    81381504,
    25,
    "struct MultiSigAction",
    "fp_expecting_len_21"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(struct VoteGlobalVaultModification)",
    81381536,
    25,
    "struct VoteGlobalVaultModification",
    "fp_expecting_len_34"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct DeterministicEma)",
    81381568,
    25,
    "struct DeterministicEma",
    "fp_expecting_len_23"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(struct SubAccountModifyAction)",
    81381664,
    25,
    "struct SubAccountModifyAction",
    "fp_expecting_len_29"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct ActionDelayer)",
    81381728,
    25,
    "struct ActionDelayer",
    "fp_expecting_len_20"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct OutcomeTracker)",
    81381792,
    25,
    "struct OutcomeTracker",
    "fp_expecting_len_21"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ReferenceOracleConfig)",
    81381856,
    25,
    "struct ReferenceOracleConfig",
    "fp_expecting_len_28"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigPayload)",
    81381888,
    25,
    "struct MultiSigPayload",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct SettledOutcomeHistory)",
    81381920,
    25,
    "struct SettledOutcomeHistory",
    "fp_expecting_len_28"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct OutcomeSideSpec)",
    81381952,
    25,
    "struct OutcomeSideSpec",
    "fp_expecting_len_22"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(unit struct NoopAction)",
    82024016,
    25,
    "unit struct NoopAction",
    "fp_expecting_len_22"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(unit struct AgentEnableDexAbstractionAction)",
    82024400,
    25,
    "unit struct AgentEnableDexAbstractionAction",
    "fp_expecting_len_43"
  ],
  [
    "vaults",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Share)",
    82024512,
    25,
    "tuple struct Share",
    "fp_expecting_len_18"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct EvmRawTxAction)",
    82894736,
    25,
    "struct EvmRawTxAction",
    "fp_expecting_len_21"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterTokensAndQuestionArgs)",
    84774192,
    25,
    "struct RegisterTokensAndQuestionArgs",
    "fp_expecting_len_36"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Unvalidated)",
    84774256,
    25,
    "tuple struct Unvalidated",
    "fp_expecting_len_24"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ReferenceOracleKey::Perp)",
    84774288,
    25,
    "tuple variant ReferenceOracleKey::Perp",
    "fp_expecting_len_38"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SettleOutcomeArgs)",
    84774448,
    25,
    "struct SettleOutcomeArgs",
    "fp_expecting_len_24"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SettleQuestionArgs)",
    84774480,
    25,
    "struct SettleQuestionArgs",
    "fp_expecting_len_25"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ValidatorL1VoteAction::CanonicalTokenDeployer)",
    84774640,
    25,
    "tuple variant ValidatorL1VoteAction::CanonicalTokenDeployer",
    "fp_expecting_len_59"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedKeywordToValue)",
    84774944,
    25,
    "tuple struct UnvalidatedKeywordToValue",
    "fp_expecting_len_38"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct AssetWire)",
    84774976,
    25,
    "tuple struct AssetWire",
    "fp_expecting_len_22"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterTemplateArgs)",
    84775072,
    25,
    "struct RegisterTemplateArgs",
    "fp_expecting_len_27"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant OutcomeDeployOperation::RegisterQuestionFromTemplate)",
    84775104,
    25,
    "struct variant OutcomeDeployOperation::RegisterQuestionFromTemplate",
    "fp_expecting_len_67"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant ValidatorL1VoteAction::ModifyAqav2)",
    84775168,
    25,
    "struct variant ValidatorL1VoteAction::ModifyAqav2",
    "fp_expecting_len_49"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct OutcomeDeployAction)",
    84775376,
    25,
    "struct OutcomeDeployAction",
    "fp_expecting_len_26"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UnvalidatedTemplateInstance)",
    84775408,
    25,
    "struct UnvalidatedTemplateInstance",
    "fp_expecting_len_34"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant UnvalidatedTemplateRole::QuestionOutcome)",
    84775472,
    25,
    "struct variant UnvalidatedTemplateRole::QuestionOutcome",
    "fp_expecting_len_55"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant OutcomeDeployOperation::RegisterAndAssociateNamedOutcome)",
    84775504,
    25,
    "struct variant OutcomeDeployOperation::RegisterAndAssociateNamedOutcome",
    "fp_expecting_len_71"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ValidatorL1VoteAction::DisablePerpDex)",
    84775744,
    25,
    "tuple variant ValidatorL1VoteAction::DisablePerpDex",
    "fp_expecting_len_51"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterTemplateGroupArgs)",
    84775776,
    25,
    "struct RegisterTemplateGroupArgs",
    "fp_expecting_len_32"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedKeyword)",
    84775968,
    25,
    "tuple struct UnvalidatedKeyword",
    "fp_expecting_len_31"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ValidatorL1VoteAction::QuarantineUser)",
    84776000,
    25,
    "tuple variant ValidatorL1VoteAction::QuarantineUser",
    "fp_expecting_len_51"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant OutcomeDeployOperation::ChangeQuestionDescription)",
    84776032,
    25,
    "struct variant OutcomeDeployOperation::ChangeQuestionDescription",
    "fp_expecting_len_64"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedKeywordToHint)",
    84776064,
    25,
    "tuple struct UnvalidatedKeywordToHint",
    "fp_expecting_len_37"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UnvalidatedNamedOutcomeTemplateInstance)",
    84776096,
    25,
    "struct UnvalidatedNamedOutcomeTemplateInstance",
    "fp_expecting_len_46"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedOutcomeNameAndDescription)",
    84776128,
    25,
    "tuple struct UnvalidatedOutcomeNameAndDescription",
    "fp_expecting_len_49"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterTokensAndOutcomeArgs)",
    84776160,
    25,
    "struct RegisterTokensAndOutcomeArgs",
    "fp_expecting_len_35"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(tuple struct PriorityRate)",
    84776288,
    25,
    "tuple struct PriorityRate",
    "fp_expecting_len_25"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ReferenceOracle)",
    84776320,
    25,
    "struct ReferenceOracle",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum UnvalidatedTemplateRole)",
    84776352,
    25,
    "enum UnvalidatedTemplateRole",
    "fp_expecting_len_28"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant ValidatorL1VoteAction::AllowHip3GrowthMode)",
    84776384,
    25,
    "tuple variant ValidatorL1VoteAction::AllowHip3GrowthMode",
    "fp_expecting_len_56"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant UnvalidatedTemplateRole::StandaloneOutcome)",
    84776448,
    25,
    "struct variant UnvalidatedTemplateRole::StandaloneOutcome",
    "fp_expecting_len_57"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant OutcomeDeployOperation::ChangeOutcomeDescription)",
    84776480,
    25,
    "struct variant OutcomeDeployOperation::ChangeOutcomeDescription",
    "fp_expecting_len_63"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct FinalizeEvmContractAction)",
    84776544,
    25,
    "struct FinalizeEvmContractAction",
    "fp_expecting_len_32"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum Aqav2Role)",
    84776576,
    25,
    "enum Aqav2Role",
    "fp_expecting_len_14"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct AuthorizeAqav2RoleAction)",
    84776608,
    25,
    "struct AuthorizeAqav2RoleAction",
    "fp_expecting_len_31"
  ],
  [
    "orderbook",
    "debug_fmt",
    "<&LevelKey as Debug>::fmt",
    85643712,
    296,
    "LevelKey",
    "RF$T"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct OracleUpdates)",
    85644240,
    25,
    "struct OracleUpdates",
    "fp_expecting_len_20"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum OracleUpdatesLabel)",
    85644272,
    25,
    "enum OracleUpdatesLabel",
    "fp_expecting_len_23"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct MidToSpotOracleEmaTracker)",
    85644368,
    25,
    "struct MidToSpotOracleEmaTracker",
    "fp_expecting_len_32"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct TopUpStrictIsolatedMarginAction)",
    85644400,
    25,
    "struct TopUpStrictIsolatedMarginAction",
    "fp_expecting_len_38"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityKey)",
    85644464,
    25,
    "struct PriorityKey",
    "fp_expecting_len_18"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(struct StartFeeTrialAction)",
    85644496,
    25,
    "struct StartFeeTrialAction",
    "fp_expecting_len_26"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UpdateUserLeverageAction)",
    85644560,
    25,
    "struct UpdateUserLeverageAction",
    "fp_expecting_len_31"
  ],
  [
    "orderbook",
    "visitor_expecting",
    "Visitor::expecting(struct TrailingStopOrderAction)",
    85644736,
    25,
    "struct TrailingStopOrderAction",
    "fp_expecting_len_30"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct OracleSnapshot)",
    85645088,
    25,
    "struct OracleSnapshot",
    "fp_expecting_len_21"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigTracker)",
    85645120,
    25,
    "struct MultiSigTracker",
    "fp_expecting_len_22"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct Oracle)",
    85645216,
    25,
    "struct Oracle",
    "fp_expecting_len_13"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UserData)",
    85645280,
    25,
    "struct UserData",
    "fp_expecting_len_15"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct BucketLimits)",
    85645376,
    25,
    "struct BucketLimits",
    "fp_expecting_len_19"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityDequeEntry)",
    85645408,
    25,
    "struct PriorityDequeEntry",
    "fp_expecting_len_25"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct BucketCounter)",
    85645568,
    25,
    "struct BucketCounter",
    "fp_expecting_len_20"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct LiquidateAction)",
    85645792,
    25,
    "struct LiquidateAction",
    "fp_expecting_len_22"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct MultiSigSigners)",
    85645856,
    25,
    "struct MultiSigSigners",
    "fp_expecting_len_22"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct PerpData)",
    85646160,
    25,
    "struct PerpData",
    "fp_expecting_len_15"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Annotation)",
    85646288,
    25,
    "struct Annotation",
    "fp_expecting_len_17"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct OraclePx)",
    85646352,
    25,
    "struct OraclePx",
    "fp_expecting_len_15"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct ActionTracker)",
    85646512,
    25,
    "struct ActionTracker",
    "fp_expecting_len_20"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UnvalidatedAnnotation)",
    85646576,
    25,
    "struct UnvalidatedAnnotation",
    "fp_expecting_len_28"
  ],
  [
    "foundation",
    "debug_fmt",
    "base::Time::fmt",
    85790576,
    293,
    "Time",
    "Time"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(enum GasAuctionName)",
    87906352,
    25,
    "enum GasAuctionName",
    "fp_expecting_len_19"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemBoleAction)",
    87906480,
    25,
    "struct SystemBoleAction",
    "fp_expecting_len_23"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SubDeployers)",
    87906608,
    25,
    "tuple struct SubDeployers",
    "fp_expecting_len_25"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct RawRateCurve)",
    87906640,
    25,
    "struct RawRateCurve",
    "fp_expecting_len_19"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct ValueState)",
    87906672,
    25,
    "struct ValueState",
    "fp_expecting_len_17"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetL1HashAdditionalRequirements)",
    87906704,
    25,
    "struct variant VoteGlobalAction::SetL1HashAdditionalRequirements",
    "fp_expecting_len_64"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Perp)",
    87906768,
    25,
    "tuple struct Perp",
    "fp_expecting_len_17"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(struct RawSignatureTracker)",
    87906960,
    25,
    "struct RawSignatureTracker",
    "fp_expecting_len_26"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct DeployerSendToEvmForFrozenUserAction)",
    87907120,
    25,
    "struct DeployerSendToEvmForFrozenUserAction",
    "fp_expecting_len_43"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexDailyPxRange)",
    87907152,
    25,
    "struct variant VoteGlobalAction::SetPerpDexDailyPxRange",
    "fp_expecting_len_55"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::TestnetAction)",
    87907216,
    25,
    "struct variant SetBole::TestnetAction",
    "fp_expecting_len_37"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct UniqueKeyState)",
    87907248,
    25,
    "struct UniqueKeyState",
    "fp_expecting_len_21"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetOutcomeConstants)",
    87907376,
    25,
    "struct variant VoteGlobalAction::SetOutcomeConstants",
    "fp_expecting_len_52"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Decibps)",
    87907408,
    25,
    "tuple struct Decibps",
    "fp_expecting_len_20"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetHip3BackstopLiquidatorParams)",
    87907504,
    25,
    "struct variant VoteGlobalAction::SetHip3BackstopLiquidatorParams",
    "fp_expecting_len_64"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::RateLimit)",
    87907536,
    25,
    "struct variant SetBole::RateLimit",
    "fp_expecting_len_33"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetReserveAccumulator)",
    87907568,
    25,
    "struct variant VoteGlobalAction::SetReserveAccumulator",
    "fp_expecting_len_54"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemUsdClassTransferAction)",
    87907600,
    25,
    "struct SystemUsdClassTransferAction",
    "fp_expecting_len_35"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::BackstopLiquidatorTokenParams)",
    87907632,
    25,
    "struct variant SetBole::BackstopLiquidatorTokenParams",
    "fp_expecting_len_53"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemApproveBuilderFeeAction)",
    87907664,
    25,
    "struct SystemApproveBuilderFeeAction",
    "fp_expecting_len_36"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct BackstopLiquidatorTokenParams)",
    87907728,
    25,
    "struct BackstopLiquidatorTokenParams",
    "fp_expecting_len_36"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SetGlobalAction)",
    87907760,
    25,
    "struct SetGlobalAction",
    "fp_expecting_len_22"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::Adl)",
    87907824,
    25,
    "struct variant SetBole::Adl",
    "fp_expecting_len_27"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(enum GasAuctionChange)",
    87907856,
    25,
    "enum GasAuctionChange",
    "fp_expecting_len_21"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexTransferLimits)",
    87907952,
    25,
    "struct variant VoteGlobalAction::SetPerpDexTransferLimits",
    "fp_expecting_len_57"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct EvmEscrowLimits)",
    87908048,
    25,
    "struct EvmEscrowLimits",
    "fp_expecting_len_22"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct Hip3LiquidatorTransferAction)",
    87908080,
    25,
    "struct Hip3LiquidatorTransferAction",
    "fp_expecting_len_35"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetOutcomeFeeScale)",
    87908176,
    25,
    "struct variant VoteGlobalAction::SetOutcomeFeeScale",
    "fp_expecting_len_51"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::CancelUserOrders)",
    87908208,
    25,
    "tuple variant VoteGlobalAction::CancelUserOrders",
    "fp_expecting_len_48"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct AgentSetAbstractionAction)",
    87908272,
    25,
    "struct AgentSetAbstractionAction",
    "fp_expecting_len_32"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::ModifyReferrer)",
    87908304,
    25,
    "struct variant VoteGlobalAction::ModifyReferrer",
    "fp_expecting_len_47"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::ModifyBroadcaster)",
    87908368,
    25,
    "tuple variant VoteGlobalAction::ModifyBroadcaster",
    "fp_expecting_len_49"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ValidatorL1UpdateReferenceOracleAction)",
    87908400,
    25,
    "struct ValidatorL1UpdateReferenceOracleAction",
    "fp_expecting_len_45"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::HaltPerpTrading)",
    87908688,
    25,
    "struct variant VoteGlobalAction::HaltPerpTrading",
    "fp_expecting_len_48"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterAssetRequest2)",
    87908752,
    25,
    "struct RegisterAssetRequest2",
    "fp_expecting_len_28"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::ResetIndex)",
    87908848,
    25,
    "struct variant SetBole::ResetIndex",
    "fp_expecting_len_34"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterReferrerAction)",
    87908880,
    25,
    "struct RegisterReferrerAction",
    "fp_expecting_len_29"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetHardPolicy)",
    87908912,
    25,
    "struct variant VoteGlobalAction::SetHardPolicy",
    "fp_expecting_len_46"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::UserIsUnrewarded)",
    87908976,
    25,
    "tuple variant VoteGlobalAction::UserIsUnrewarded",
    "fp_expecting_len_48"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::QuarantineUser)",
    87909040,
    25,
    "tuple variant VoteGlobalAction::QuarantineUser",
    "fp_expecting_len_46"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetBole::Reserve)",
    87909072,
    25,
    "struct variant SetBole::Reserve",
    "fp_expecting_len_31"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct User)",
    87909136,
    25,
    "tuple struct User",
    "fp_expecting_len_17"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct SetSubDeployerInput)",
    87909168,
    25,
    "struct SetSubDeployerInput",
    "fp_expecting_len_26"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(struct TestnetReassessFeesAction)",
    87909264,
    25,
    "struct TestnetReassessFeesAction",
    "fp_expecting_len_32"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexMaxNUsersWithPositions)",
    87909296,
    25,
    "struct variant VoteGlobalAction::SetPerpDexMaxNUsersWithPositions",
    "fp_expecting_len_65"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct GasAuctionChangeParams)",
    87909360,
    25,
    "struct GasAuctionChangeParams",
    "fp_expecting_len_29"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::EnableQuoteToken)",
    87909392,
    25,
    "struct variant VoteGlobalAction::EnableQuoteToken",
    "fp_expecting_len_49"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::DeployGasAuctionChange)",
    87909456,
    25,
    "tuple variant VoteGlobalAction::DeployGasAuctionChange",
    "fp_expecting_len_54"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetCoreWriterActionEnabled)",
    87909520,
    25,
    "struct variant VoteGlobalAction::SetCoreWriterActionEnabled",
    "fp_expecting_len_59"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::ModifyNonCirculatingSupply)",
    87909616,
    25,
    "struct variant VoteGlobalAction::ModifyNonCirculatingSupply",
    "fp_expecting_len_59"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetEvmPrecompileEnabled)",
    87909648,
    25,
    "struct variant VoteGlobalAction::SetEvmPrecompileEnabled",
    "fp_expecting_len_56"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct RateCurve)",
    87909808,
    25,
    "struct RateCurve",
    "fp_expecting_len_16"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct RawMarginTable)",
    87909904,
    25,
    "struct RawMarginTable",
    "fp_expecting_len_21"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct NewPriorityRateDelayParams)",
    87909936,
    25,
    "struct NewPriorityRateDelayParams",
    "fp_expecting_len_33"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct BoleAction)",
    87910000,
    25,
    "struct BoleAction",
    "fp_expecting_len_17"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetUsdcRouting::PreferCctp)",
    87910032,
    25,
    "struct variant SetUsdcRouting::PreferCctp",
    "fp_expecting_len_41"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct BackstopLiquidator)",
    87910096,
    25,
    "struct BackstopLiquidator",
    "fp_expecting_len_25"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(struct RegisterAssetRequest)",
    87910128,
    25,
    "struct RegisterAssetRequest",
    "fp_expecting_len_27"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::UserCanLiquidate)",
    87910160,
    25,
    "tuple variant VoteGlobalAction::UserCanLiquidate",
    "fp_expecting_len_48"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(tuple variant VoteGlobalAction::SetMaxOiPerSecond)",
    87910224,
    25,
    "tuple variant VoteGlobalAction::SetMaxOiPerSecond",
    "fp_expecting_len_49"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct SetSubDeployerInput)",
    87910288,
    25,
    "struct SetSubDeployerInput",
    "fp_expecting_len_26"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetEvmBlockDuration)",
    87910320,
    25,
    "struct variant VoteGlobalAction::SetEvmBlockDuration",
    "fp_expecting_len_52"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration)",
    87910416,
    25,
    "struct variant VoteGlobalAction::SetFinishedDepositVotePruneDuration",
    "fp_expecting_len_68"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetReferenceOracleConfig)",
    87910544,
    25,
    "struct variant VoteGlobalAction::SetReferenceOracleConfig",
    "fp_expecting_len_57"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct ScalarUpdates)",
    87910576,
    25,
    "struct ScalarUpdates",
    "fp_expecting_len_20"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexOpenInterestSzCapPerPerp)",
    87910608,
    25,
    "struct variant VoteGlobalAction::SetPerpDexOpenInterestSzCapPerPerp",
    "fp_expecting_len_67"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetPerpDexOpenInterestCap)",
    87910640,
    25,
    "struct variant VoteGlobalAction::SetPerpDexOpenInterestCap",
    "fp_expecting_len_58"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant SetUsdcEvmContract::Link)",
    87910672,
    25,
    "struct variant SetUsdcEvmContract::Link",
    "fp_expecting_len_39"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(enum SignatureTrackerName)",
    87910736,
    25,
    "enum SignatureTrackerName",
    "fp_expecting_len_25"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct ApproveAgentAction3)",
    87910800,
    25,
    "struct ApproveAgentAction3",
    "fp_expecting_len_26"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct variant VoteGlobalAction::SetAqav2InterestEnabled)",
    87910832,
    25,
    "struct variant VoteGlobalAction::SetAqav2InterestEnabled",
    "fp_expecting_len_56"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct RawMarginTier)",
    87910960,
    25,
    "struct RawMarginTier",
    "fp_expecting_len_20"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UnvalidatedReferenceOracleConfigChange)",
    87910992,
    25,
    "struct UnvalidatedReferenceOracleConfigChange",
    "fp_expecting_len_45"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct GossipPriorityParams)",
    90268976,
    25,
    "struct GossipPriorityParams",
    "fp_expecting_len_27"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Locus)",
    90269200,
    25,
    "struct Locus",
    "fp_expecting_len_12"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant TemplateRole::QuestionOutcome)",
    90269360,
    25,
    "struct variant TemplateRole::QuestionOutcome",
    "fp_expecting_len_44"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityTracker)",
    90269392,
    25,
    "struct PriorityTracker",
    "fp_expecting_len_22"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct EvmUserState)",
    90269424,
    25,
    "struct EvmUserState",
    "fp_expecting_len_19"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityGasPaid)",
    90269488,
    25,
    "struct PriorityGasPaid",
    "fp_expecting_len_22"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum Hip3BackstopLiquidatorMode)",
    90269520,
    25,
    "enum Hip3BackstopLiquidatorMode",
    "fp_expecting_len_31"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct Hip3Schema)",
    90269552,
    25,
    "struct Hip3Schema",
    "fp_expecting_len_17"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum Hint)",
    90269584,
    25,
    "enum Hint",
    "fp_expecting_len_09"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct TemplateId)",
    90269648,
    25,
    "tuple struct TemplateId",
    "fp_expecting_len_23"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(enum DelayedActionBroadcaster)",
    90269744,
    25,
    "enum DelayedActionBroadcaster",
    "fp_expecting_len_29"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PriorityRateDelayParams)",
    90269776,
    25,
    "struct PriorityRateDelayParams",
    "fp_expecting_len_30"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct Hip3StarState)",
    90269808,
    25,
    "struct Hip3StarState",
    "fp_expecting_len_20"
  ],
  [
    "node-runtime",
    "visitor_expecting",
    "Visitor::expecting(struct PublisherVisorVersionReport)",
    90269968,
    25,
    "struct PublisherVisorVersionReport",
    "fp_expecting_len_34"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum TemplateRole)",
    90270192,
    25,
    "enum TemplateRole",
    "fp_expecting_len_17"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(enum DexDisabledState)",
    90270224,
    25,
    "enum DexDisabledState",
    "fp_expecting_len_21"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant TemplateRole::StandaloneOutcome)",
    90270352,
    25,
    "struct variant TemplateRole::StandaloneOutcome",
    "fp_expecting_len_46"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct TemplateTracker)",
    90270384,
    25,
    "struct TemplateTracker",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct BolePool)",
    90270448,
    25,
    "struct BolePool",
    "fp_expecting_len_15"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Discount)",
    90270608,
    25,
    "tuple struct Discount",
    "fp_expecting_len_21"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(enum Hip3SubDeployerActionVariant)",
    90270640,
    25,
    "enum Hip3SubDeployerActionVariant",
    "fp_expecting_len_33"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Hip3Deployer)",
    90270768,
    25,
    "tuple struct Hip3Deployer",
    "fp_expecting_len_25"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Template)",
    90270800,
    25,
    "struct Template",
    "fp_expecting_len_15"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UserTokenState)",
    90270832,
    25,
    "struct UserTokenState",
    "fp_expecting_len_21"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct UserTokenLegState)",
    90270896,
    25,
    "struct UserTokenLegState",
    "fp_expecting_len_24"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Boms)",
    90270960,
    25,
    "tuple struct Boms",
    "fp_expecting_len_17"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Date)",
    90271024,
    25,
    "tuple struct Date",
    "fp_expecting_len_17"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(struct Hip3ApprovedUserState)",
    90271088,
    25,
    "struct Hip3ApprovedUserState",
    "fp_expecting_len_28"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct LocusMisc)",
    90271120,
    25,
    "struct LocusMisc",
    "fp_expecting_len_16"
  ],
  [
    "assets",
    "debug_fmt",
    "Spot::fmt",
    90485552,
    293,
    "Spot",
    "Spot"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedVec)",
    92084400,
    25,
    "tuple struct UnvalidatedVec",
    "fp_expecting_len_27"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Broadcaster)",
    92084464,
    25,
    "tuple struct Broadcaster",
    "fp_expecting_len_24"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedMap)",
    92084496,
    25,
    "tuple struct UnvalidatedMap",
    "fp_expecting_len_27"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedCollection)",
    92084816,
    25,
    "tuple struct UnvalidatedCollection",
    "fp_expecting_len_34"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedString)",
    92084848,
    25,
    "tuple struct UnvalidatedString",
    "fp_expecting_len_30"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct UnvalidatedSet)",
    92084880,
    25,
    "tuple struct UnvalidatedSet",
    "fp_expecting_len_27"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum BoleOperation)",
    92084912,
    25,
    "enum BoleOperation",
    "fp_expecting_len_18"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(tuple struct SignatureTracker)",
    92084944,
    25,
    "tuple struct SignatureTracker",
    "fp_expecting_len_29"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Address)",
    92085072,
    25,
    "tuple struct Address",
    "fp_expecting_len_20"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct PxEmaTracker)",
    92085104,
    25,
    "tuple struct PxEmaTracker",
    "fp_expecting_len_25"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(tuple struct L1Hash)",
    92085136,
    25,
    "tuple struct L1Hash",
    "fp_expecting_len_19"
  ],
  [
    "orderbook",
    "debug_fmt",
    "<&&BookOrderKey as Debug>::fmt",
    93588704,
    299,
    "BookOrderKey",
    "RF$T"
  ],
  [
    "orderbook",
    "debug_fmt",
    "<&&Oid as Debug>::fmt",
    93591888,
    299,
    "Oid",
    "RF$T"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct CUserModifyAction)",
    93593392,
    25,
    "struct CUserModifyAction",
    "fp_expecting_len_24"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct ValidatorSignWithdrawalAction)",
    93593648,
    25,
    "struct ValidatorSignWithdrawalAction",
    "fp_expecting_len_36"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(tuple struct DestinationChainId)",
    93593808,
    25,
    "tuple struct DestinationChainId",
    "fp_expecting_len_31"
  ],
  [
    "consensus",
    "visitor_expecting",
    "Visitor::expecting(struct SignValidatorSetUpdateAction)",
    93593968,
    25,
    "struct SignValidatorSetUpdateAction",
    "fp_expecting_len_35"
  ],
  [
    "orderbook",
    "visitor_expecting",
    "Visitor::expecting(struct Half)",
    93594096,
    25,
    "struct Half",
    "fp_expecting_len_11"
  ],
  [
    "orderbook",
    "visitor_expecting",
    "Visitor::expecting(tuple struct Oid)",
    93594128,
    25,
    "tuple struct Oid",
    "fp_expecting_len_16"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct L1ValidatorVoteBridgeDepositAction)",
    93594192,
    25,
    "struct L1ValidatorVoteBridgeDepositAction",
    "fp_expecting_len_41"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct UserDexAbstractionAction)",
    93594256,
    25,
    "struct UserDexAbstractionAction",
    "fp_expecting_len_31"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemSpotSendAction)",
    93594448,
    25,
    "struct SystemSpotSendAction",
    "fp_expecting_len_27"
  ],
  [
    "fees",
    "visitor_expecting",
    "Visitor::expecting(struct SubBuilder)",
    93594832,
    25,
    "struct SubBuilder",
    "fp_expecting_len_17"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct SystemSendAssetAction)",
    93594992,
    25,
    "struct SystemSendAssetAction",
    "fp_expecting_len_28"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct ReserveAccumulator)",
    93595024,
    25,
    "struct ReserveAccumulator",
    "fp_expecting_len_25"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct UserPortfolioMarginAction)",
    93595376,
    25,
    "struct UserPortfolioMarginAction",
    "fp_expecting_len_32"
  ],
  [
    "action-wire",
    "visitor_expecting",
    "Visitor::expecting(struct AgentSendAssetAction)",
    93595504,
    25,
    "struct AgentSendAssetAction",
    "fp_expecting_len_27"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct EvmContract)",
    94564144,
    25,
    "struct EvmContract",
    "fp_expecting_len_18"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct GasAuction)",
    94564208,
    25,
    "struct GasAuction",
    "fp_expecting_len_17"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(enum QuoteTokenStatus)",
    94564400,
    25,
    "enum QuoteTokenStatus",
    "fp_expecting_len_21"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Reserves)",
    94564528,
    25,
    "struct Reserves",
    "fp_expecting_len_15"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct ReserveLegState)",
    94564752,
    25,
    "struct ReserveLegState",
    "fp_expecting_len_22"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Reserve)",
    94564816,
    25,
    "struct Reserve",
    "fp_expecting_len_14"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct LegMap)",
    94564880,
    25,
    "tuple struct LegMap",
    "fp_expecting_len_19"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct MedianStreamTracker)",
    94564912,
    25,
    "struct MedianStreamTracker",
    "fp_expecting_len_26"
  ],
  [
    "dex-registry",
    "visitor_expecting",
    "Visitor::expecting(enum GrowthMode)",
    94565040,
    25,
    "enum GrowthMode",
    "fp_expecting_len_15"
  ],
  [
    "orderbook",
    "visitor_expecting",
    "Visitor::expecting(enum Retracement)",
    94565072,
    25,
    "enum Retracement",
    "fp_expecting_len_16"
  ],
  [
    "foundation",
    "visitor_expecting",
    "Visitor::expecting(struct LatestValue)",
    94565104,
    25,
    "struct LatestValue",
    "fp_expecting_len_18"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(enum MarginMode)",
    94565136,
    25,
    "enum MarginMode",
    "fp_expecting_len_15"
  ],
  [
    "assets",
    "visitor_expecting",
    "Visitor::expecting(tuple struct TokenId)",
    94565488,
    25,
    "tuple struct TokenId",
    "fp_expecting_len_20"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct Aqav2DailyInterestRecord)",
    94565616,
    25,
    "struct Aqav2DailyInterestRecord",
    "fp_expecting_len_31"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(tuple struct ReserveIndex)",
    94565648,
    25,
    "tuple struct ReserveIndex",
    "fp_expecting_len_25"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct MaxLeverage)",
    94565680,
    25,
    "tuple struct MaxLeverage",
    "fp_expecting_len_24"
  ],
  [
    "l1-shared",
    "debug_fmt",
    "<&Unverified as Debug>::fmt",
    95456000,
    296,
    "Unverified",
    "RF$T"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(tuple struct MarginTableId)",
    95457136,
    25,
    "tuple struct MarginTableId",
    "fp_expecting_len_26"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct SignedAuthorizationWire)",
    95457296,
    25,
    "struct SignedAuthorizationWire",
    "fp_expecting_len_30"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(enum UsdcRouting)",
    95457424,
    25,
    "enum UsdcRouting",
    "fp_expecting_len_16"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct Position)",
    95457520,
    25,
    "struct Position",
    "fp_expecting_len_15"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(enum EventType)",
    95457840,
    25,
    "enum EventType",
    "fp_expecting_len_14"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct UserAndUsd)",
    95457872,
    25,
    "struct UserAndUsd",
    "fp_expecting_len_17"
  ],
  [
    "l1-shared",
    "visitor_expecting",
    "Visitor::expecting(struct UserAndNonce)",
    95457936,
    25,
    "struct UserAndNonce",
    "fp_expecting_len_19"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct DestinationAndUsd)",
    95458000,
    25,
    "struct DestinationAndUsd",
    "fp_expecting_len_24"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct variant Leverage::Isolated)",
    95458160,
    25,
    "struct variant Leverage::Isolated",
    "fp_expecting_len_33"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct FundingTracker)",
    95458224,
    25,
    "struct FundingTracker",
    "fp_expecting_len_21"
  ],
  [
    "storage",
    "visitor_expecting",
    "Visitor::expecting(struct EvmArchiveBlock)",
    95458288,
    25,
    "struct EvmArchiveBlock",
    "fp_expecting_len_22"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct DepositVoteStats)",
    95458384,
    25,
    "struct DepositVoteStats",
    "fp_expecting_len_23"
  ],
  [
    "bridge",
    "visitor_expecting",
    "Visitor::expecting(struct FinishedDeposit)",
    95458704,
    25,
    "struct FinishedDeposit",
    "fp_expecting_len_22"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct CumFunding)",
    95458800,
    25,
    "struct CumFunding",
    "fp_expecting_len_17"
  ],
  [
    "risk",
    "visitor_expecting",
    "Visitor::expecting(struct UserStates)",
    95458864,
    25,
    "struct UserStates",
    "fp_expecting_len_17"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct SystemTxWire)",
    95459056,
    25,
    "struct SystemTxWire",
    "fp_expecting_len_19"
  ],
  [
    "evm",
    "visitor_expecting",
    "Visitor::expecting(struct SealedHeaderWire)",
    95459184,
    25,
    "struct SealedHeaderWire",
    "fp_expecting_len_23"
  ],
  [
    "exchange",
    "visitor_expecting",
    "Visitor::expecting(struct variant UsdcRouting::PreferCctp)",
    95459504,
    25,
    "struct variant UsdcRouting::PreferCctp",
    "fp_expecting_len_38"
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
        if s[2] == 4:  # SHT_RELA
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
        if not ("fp_debug_w1" in name or "RF$T" in name or "fp_expecting_len_" in name):
            continue
        body = obj[sh_offset : sh_offset + sh_size]
        rels = [r for r in relas_by_sec.get(idx, []) if 0 <= r["offset"] < sh_size]
        out.append((name, body, rels))
    return out


def compile_source(rebuild: bool = False) -> tuple[list[tuple[str, bytes, list[dict]]], str]:
    _exact_bool(rebuild, "rebuild")
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    target_base = Path(
        os.environ.get(
            "CARGO_TARGET_DIR",
            str(REPO_ROOT / "work" / "target" / "assets-fees-book"),
        )
    )
    build_dir = target_base / "fp_debug_w1_obj"
    build_dir.mkdir(parents=True, exist_ok=True)
    bin_out = build_dir / "fp_debug_w1"
    src_hash_file = build_dir / "main.rs.sha256"
    src_sha = hashlib.sha256(SRC_PATH.read_bytes()).hexdigest()

    need_build = (
        rebuild
        or not bin_out.is_file()
        or not src_hash_file.is_file()
        or src_hash_file.read_text(encoding="utf-8").strip() != src_sha
        or not any(build_dir.glob("fp_debug_w1*.rcgu.o"))
    )
    if need_build:
        for old in build_dir.glob("fp_debug_w1*"):
            if old.is_file():
                old.unlink()
        proc = subprocess.run(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-name",
                "fp_debug_w1",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "lto=thin",
                "-C",
                "save-temps",
                "-o",
                str(bin_out),
                str(SRC_PATH),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"rustc failed: {proc.stderr}")
        if proc.stderr.strip():
            raise RuntimeError(f"unexpected rustc warnings: {proc.stderr}")
        src_hash_file.write_text(src_sha + "\n", encoding="utf-8")

    pool: list[tuple[str, bytes, list[dict]]] = []
    for obj_path in sorted(build_dir.glob("fp_debug_w1*.rcgu.o")):
        raw = obj_path.read_bytes()
        if raw[:4] == b"\x7fELF":
            pool.extend(extract_obj_functions(raw))
    return pool, ver


def verify_rodata_anchor(binary: bytes, start: int, size: int, anchor_value: str) -> None:
    _exact_image_data(binary, "binary")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    _exact_str(anchor_value, "anchor_value")
    tbytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (start - TEXT_VA) + size]
    needle = anchor_value.encode("ascii")
    for i in range(len(tbytes) - 7):
        if tbytes[i] in (0x48, 0x4C) and tbytes[i + 1] == 0x8D and (tbytes[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", tbytes, i + 3)[0]
            tgt = (start + i + 7) + disp
            if RODATA_VA <= tgt < RODATA_VA + RODATA_SZ:
                ro_off = RODATA_OFF + (tgt - RODATA_VA)
                if binary[ro_off : ro_off + len(needle)] == needle:
                    return
    raise RuntimeError(f"rodata anchor {anchor_value!r} not found in 0x{start:x}")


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
            ("start", "end"),
            ("start_va", "end_va"),
            ("start_addr", "end_addr"),
            ("va_start", "va_end"),
            ("fde_start", "fde_end"),
        ):
            if sk in obj and ek in obj:
                s, e = _to_int(obj[sk]), _to_int(obj[ek])
                break
        if s is None:
            for sk, lk in (
                ("start", "size"),
                ("start_va", "size"),
                ("va", "size"),
                ("va", "len"),
                ("start", "length"),
                ("start_va", "bytes"),
                ("start_va", "size_bytes"),
                ("fde_start", "fde_size"),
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

    def _check_against(bs: int, be: int, source_label: str, allow_exact: bool = False) -> None:
        idx = bisect.bisect_right(int_starts, bs) - 1
        for j in (idx, idx + 1):
            if 0 <= j < len(intervals):
                s, e = intervals[j]
                if s < be and bs < e:
                    if allow_exact and (s, e) == (bs, be):
                        continue
                    raise RuntimeError(
                        f"overlap with {source_label}: 0x{s:x}..0x{e:x} vs 0x{bs:x}..0x{be:x}"
                    )

    bw = json.loads(BYTE_WINDOWS_JSON.read_text(encoding="utf-8"))
    for w in bw.get("windows", []):
        bs = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        be = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        wid = str(w.get("id", w.get("unit", "")))
        allow_self = "dependency" not in w and (
            wid.startswith("node115-fp-dbg-w1-") or wid.startswith("node115-fp-w11-")
        )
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
    pool, rustc_ver = compile_source(rebuild=rebuild)

    # Index compiled functions by size for O(1) lookup across 812 targets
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
        verify_rodata_anchor(binary, start, size, anchor_val)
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
                "id": f"node115-fp-dbg-w1-{comp}-{start:x}",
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
        "work_item": "RE-001-node115-first-party-debug-wave1-census",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "compiler": {
            "rustc_version": rustc_ver,
            "flags": [
                "--edition=2021",
                "--crate-name",
                "fp_debug_w1",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "lto=thin",
                "-C",
                "save-temps",
            ],
            "external_dependencies": [],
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


def verify_records_against_live(
    recorded: dict, live: dict, bodies_on_disk: bytes, live_bodies: bytes
) -> None:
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
            "id",
            "component",
            "kind",
            "label",
            "start",
            "end",
            "size",
            "raw_equal_bytes",
            "body_offset",
            "body_sha256",
            "target_body_sha256",
            "relocations",
            "relocation_offsets",
            "non_reloc_diffs",
            "anchor_kind",
            "anchor",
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
    bk = sm["by_kind"]
    print(
        f"PASS: {sm['windows']}/{sm['windows']} relocation-qualified, "
        f"{sm['total_bytes']} B ({sm['raw_equal_bytes']} raw-equal = "
        f"{100.0 * sm['raw_equal_bytes'] / sm['total_bytes']:.2f}%, "
        f"debug_fmt={bk['debug_fmt']['windows']}w/{bk['debug_fmt']['bytes']}B, "
        f"visitor_expecting={bk['visitor_expecting']['windows']}w/{bk['visitor_expecting']['bytes']}B, "
        f"components={len(sm['by_component'])}), {neg}/4 negative controls rejected"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
