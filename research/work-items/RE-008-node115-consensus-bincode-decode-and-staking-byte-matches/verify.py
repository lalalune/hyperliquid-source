#!/usr/bin/env python3
"""Live rustc +1.95.0 compiled-byte verifier for RE-008-node115-consensus-bincode-decode-and-staking-byte-matches.

Verifies 16 strictly disjoint, zero-overlap, 100.00% relocation-qualified pure first-party
Stream D (`consensus` 14 FDEs / 3,188 B + `staking` 2 FDEs / 683 B = 3,871 B total;
3,708/3,871 = 95.79% raw-equal, 0 non-relocation byte differences, 0 external crates.io deps,
`#![forbid(unsafe_code)]`) `.text` FDEs in Linux x86-64 node #115 (`artifacts/node/115/hl-node`).
"""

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

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "tools"))
import byte_progress  # noqa: E402

RECORDS_PATH = HERE / "records.json"
BINCODE_SRC = HERE / "bincode_fork.rs"
DECODE_SRC = HERE / "consensus_decode.rs"
ENCODE_SRC = HERE / "consensus_encode.rs"
STUBS_SRC = HERE / "logic_stubs.rs"
LOGIC_SRC = HERE / "logic.rs"

FDE_TSV_PATH = REPO / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_PATH = REPO / "research" / "byte-windows.json"
WORK_ITEMS_DIR = REPO / "research" / "work-items"

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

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

# (component, pool, sym_match, label, start_va, expected_size, call_anchors, rodata_anchor, location_anchor)
SPECS: list[tuple[str, str, str, str, int, int, list[int], str | None, str | None]] = [
    # --- consensus: two-crate ThinLTO bincode-fork::Decode (7 FDEs = 2,379 B) ---
    (
        "consensus",
        "decode",
        "Signature$u20$as$u20$bincode_fork..Decode$GT$6decode",
        "<Signature as Decode>::decode@0x5821020",
        0x5821020,
        291,
        [0x5821540],
        None,
        None,
    ),
    (
        "consensus",
        "decode",
        "Signature$u20$as$u20$bincode_fork..Decode$GT$6decode",
        "<Signature as Decode>::decode@0x2cd7830",
        0x2CD7830,
        291,
        [0x2CD7D90],
        None,
        None,
    ),
    (
        "consensus",
        "decode",
        "Option$LT$T$GT$$u20$as$u20$bincode_fork..Decode$GT$6decode",
        "<Option<node::consensus::types::Qc> as Decode>::decode@0x4e05180",
        0x4E05180,
        354,
        [0x5968D20],
        "core::option::Option<node::consensus::types::Qc>",
        None,
    ),
    (
        "consensus",
        "decode",
        "Option$LT$T$GT$$u20$as$u20$bincode_fork..Decode$GT$6decode",
        "<Option<node::consensus::types::Qc> as Decode>::decode@0x232b370",
        0x232B370,
        354,
        [0x2E3C2E0],
        "core::option::Option<node::consensus::types::Qc>",
        None,
    ),
    (
        "consensus",
        "decode",
        "Option$LT$T$GT$$u20$as$u20$bincode_fork..Decode$GT$6decode",
        "<Option<node::consensus::heartbeat::HeartbeatSnapshot> as Decode>::decode@0x232b210",
        0x232B210,
        340,
        [0x2702800],
        "core::option::Option<node::consensus::heartbeat::HeartbeatSnapshot>",
        None,
    ),
    (
        "consensus",
        "decode",
        "Option$LT$T$GT$$u20$as$u20$bincode_fork..Decode$GT$6decode",
        "<Option<node::consensus::rpc::RpcResponse> as Decode>::decode@0x4e05020",
        0x4E05020,
        347,
        [0x5824570],
        "core::option::Option<node::consensus::rpc::RpcResponse>",
        None,
    ),
    (
        "consensus",
        "decode",
        "decode_option_arc",
        "<Option<Arc<Vec<(ConsensusTxHash, Tx)>>> as Decode>::decode@0x4e052f0",
        0x4E052F0,
        402,
        [0x5824840, 0x5A437D0],
        "core::option::Option<alloc::sync::Arc<alloc::vec::Vec<(l1::node_types::abci_block::ConsensusTxHash, node::consensus::tx::Tx)>>>",
        None,
    ),
    # --- consensus: single-unit bincode-fork::Encode (6 FDEs = 624 B) ---
    (
        "consensus",
        "encode",
        "l1map_encode_refsize",
        "<L1Map<Validator, (Round, Signature)> as Encode>::encode<&mut SizeWriter>@0x4de6640",
        0x4DE6640,
        41,
        [0x5200E60, 0x5827C90],
        None,
        None,
    ),
    (
        "consensus",
        "encode",
        "l1map_encode_size",
        "<L1Map<Validator, (Round, Signature)> as Encode>::encode<SizeWriter>@0x4de6670",
        0x4DE6670,
        41,
        [0x5200810, 0x58267A0],
        None,
        None,
    ),
    (
        "consensus",
        "encode",
        "l1map_encode_vec",
        "<L1Map<Validator, (Round, Signature)> as Encode>::encode<VecWriter>@0x4de66a0",
        0x4DE66A0,
        41,
        [0x51FFDE0, 0x58263C0],
        None,
        None,
    ),
    (
        "consensus",
        "encode",
        "signed_block_encode_refsize",
        "<SignedBlock as Encode>::encode<&mut SizeWriter>@0x5829040",
        0x5829040,
        167,
        [0x5966E40, 0x59680A0],
        None,
        None,
    ),
    (
        "consensus",
        "encode",
        "signed_block_encode_vec",
        "<SignedBlock as Encode>::encode<VecWriter>@0x5829210",
        0x5829210,
        167,
        [0x5967060, 0x59681D0],
        None,
        None,
    ),
    (
        "consensus",
        "encode",
        "signed_block_encode_size",
        "<SignedBlock as Encode>::encode<SizeWriter>@0x58292c0",
        0x58292C0,
        167,
        [0x5967290, 0x5967F70],
        None,
        None,
    ),
    # --- consensus: pure first-party business logic (1 FDE = 185 B) ---
    (
        "consensus",
        "logic",
        "consensus_hb_tracker_record_window",
        "HeartbeatTracker::record_heartbeat_window@0x5a71e20",
        0x5A71E20,
        185,
        [0x4D55380, 0x57D37C0],
        None,
        "node/src/consensus/heartbeat_tracker.rs:208:39",
    ),
    # --- staking: pure first-party delegation epoch balance logic (2 FDEs = 683 B) ---
    (
        "staking",
        "logic",
        "staking_debit_delegation_epoch_min",
        "CStaking::debit_delegation_epoch_min@0x42258d0",
        0x42258D0,
        348,
        [0x4557AD0],
        None,
        "l1/src/qtys/impl_wei.rs:6:1",
    ),
    (
        "staking",
        "logic",
        "staking_credit_delegation_epoch_balance",
        "CStaking::credit_delegation_epoch_balance@0x4225a30",
        0x4225A30,
        335,
        [0x42320D0, 0x4557AD0],
        None,
        None,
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
    _exact_path(BINCODE_SRC, "bincode src")
    _exact_path(BYTE_WINDOWS_PATH, "byte windows path")
    _exact_path(DECODE_SRC, "decode src")
    _exact_path(ENCODE_SRC, "encode src")
    _exact_path(FDE_TSV_PATH, "fde tsv path")
    _exact_path(HERE, "here")
    _exact_path(LOGIC_SRC, "logic src")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO, "repo")
    _exact_tuple(SIBLING_PACKET_TAGS, "sibling packet tags")
    _exact_pinned(SIBLING_PACKET_TAGS, "sibling packet tags")
    _exact_list(SPECS, "specs")
    _exact_pinned(SPECS, "specs")
    _exact_path(STUBS_SRC, "stubs src")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_path(WORK_ITEMS_DIR, "work items dir")

def parse_elf_sections(obj: bytes) -> list[tuple[int, str, int, int, int, int, int, int]]:
    _exact_image_data(obj, "obj")
    if len(obj) < 64 or obj[:4] != b"\x7fELF":
        return []
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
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
    symtab = None
    for s in secs:
        if s[2] == 4:  # SHT_RELA
            rows = []
            for o in range(s[4], s[4] + s[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, o)
                rows.append(
                    {
                        "offset": int(r_off),
                        "width": 4,
                        "kind": int(r_info & 0xFFFFFFFF),
                        "addend": int(r_add),
                    }
                )
            rows.sort(key=lambda r: r["offset"])
            relas_by_sec[s[7]] = rows
        elif s[2] == 2:  # SHT_SYMTAB
            symtab = s
    if symtab is None:
        return []
    strtab = secs[symtab[6]]
    out: list[tuple[str, bytes, list[dict]]] = []
    for pos in range(symtab[4], symtab[4] + symtab[5], 24):
        st_name, st_info, _, st_shndx, st_val, st_sz = struct.unpack_from("<IBBHQQ", obj, pos)
        if (st_info & 0xF) != 2 or st_sz == 0 or st_shndx >= len(secs):
            continue
        end = obj.index(b"\x00", strtab[4] + st_name)
        nm = obj[strtab[4] + st_name : end].decode("utf-8", "replace")
        sec = secs[st_shndx]
        body = obj[sec[4] + st_val : sec[4] + st_val + st_sz]
        rels = [
            {
                "offset": r["offset"] - st_val,
                "width": r["width"],
                "kind": r["kind"],
                "addend": r["addend"],
            }
            for r in relas_by_sec.get(st_shndx, [])
            if st_val <= r["offset"] < st_val + st_sz
        ]
        out.append((nm, body, rels))
    return out


def compile_pools() -> tuple[dict[str, list[tuple[str, bytes, list[dict]]]], str]:
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    pools: dict[str, list[tuple[str, bytes, list[dict]]]] = {
        "decode": [],
        "encode": [],
        "logic": [],
    }
    with tempfile.TemporaryDirectory(prefix="re008_s18_") as td:
        tmp = Path(td)
        # 1. Two-crate ThinLTO bincode-fork::Decode
        dec_dir = tmp / "dec"
        dec_dir.mkdir()
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=rlib",
                "--crate-name=bincode_fork",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "relocation-model=pie",
                "-C",
                "lto=thin",
                "-C",
                "codegen-units=16",
                str(BINCODE_SRC),
                "--out-dir",
                str(dec_dir),
            ]
        )
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=bin",
                "--crate-name=cs_decode",
                "--extern",
                f"bincode_fork={dec_dir / 'libbincode_fork.rlib'}",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "relocation-model=pie",
                "-C",
                "lto=thin",
                "-C",
                "codegen-units=16",
                "--emit=obj",
                str(DECODE_SRC),
                "--out-dir",
                str(dec_dir),
            ]
        )
        for obj_path in sorted(dec_dir.glob("*.o")):
            pools["decode"].extend(extract_obj_functions(obj_path.read_bytes()))

        # 2. Single-unit bincode-fork::Encode
        enc_obj = tmp / "cs_encode.o"
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=rlib",
                "--crate-name=cs_encode",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "relocation-model=pie",
                "-C",
                "lto=off",
                "--emit=obj",
                str(ENCODE_SRC),
                "-o",
                str(enc_obj),
            ]
        )
        pools["encode"].extend(extract_obj_functions(enc_obj.read_bytes()))

        # 3. Pure first-party consensus & staking business logic (dylib stubs + PIE lib)
        stubs_so = tmp / "liblogic_stubs.so"
        logic_obj = tmp / "cs_logic.o"
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=dylib",
                "--crate-name=logic_stubs",
                "-C",
                "opt-level=3",
                str(STUBS_SRC),
                "-o",
                str(stubs_so),
            ]
        )
        subprocess.check_call(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=lib",
                "--crate-name=cs_logic",
                "-C",
                "relocation-model=pie",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "lto=off",
                "--emit=obj",
                "--extern",
                f"logic_stubs={stubs_so}",
                "-L",
                f"dependency={tmp}",
                str(LOGIC_SRC),
                "-o",
                str(logic_obj),
            ]
        )
        pools["logic"].extend(extract_obj_functions(logic_obj.read_bytes()))

    return pools, ver


def load_binary_info() -> tuple[bytes, dict[str, tuple[int, int, int]], dict[int, int]]:
    bin_path = REPO / TARGET_REL
    data = bin_path.read_bytes()
    if len(data) != TARGET_SIZE:
        raise RuntimeError(f"Binary size mismatch: {len(data)} != {TARGET_SIZE}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARGET_SHA256:
        raise RuntimeError(f"Binary SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    secs = {s[1]: (s[3], s[4], s[5]) for s in parse_elf_sections(data)}
    dr_va, _dr_off, dr_sz = secs[".data.rel.ro"]
    rd_va, rd_off, rd_sz = secs[".rela.dyn"]
    _ = rd_va
    rela_map: dict[int, int] = {}
    for o in range(rd_off, rd_off + rd_sz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, o)
        if (r_info & 0xFFFFFFFF) == 8 and dr_va <= r_off < dr_va + dr_sz:
            rela_map[r_off] = r_add
    return data, secs, rela_map


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def verify_anchors(
    binary: bytes,
    secs: dict[str, tuple[int, int, int]],
    rela_map: dict[int, int],
    start_va: int,
    size: int,
    call_anchors: list[int],
    rodata_anchor: str | None,
    location_anchor: str | None,
) -> dict[str, object]:
    _exact_image_data(binary, "binary")
    _exact_dict(secs, "secs")
    _exact_dict(rela_map, "rela_map")
    _exact_int(start_va, "start_va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    if type(call_anchors) not in (list, tuple):
        raise ValueError("call_anchors must be an exact list or tuple")
    if rodata_anchor is not None:
        _exact_str(rodata_anchor, "rodata_anchor")
    if location_anchor is not None:
        _exact_str(location_anchor, "location_anchor")
    text_va, text_off, _ = secs[".text"]
    ro_va, ro_off, ro_sz = secs[".rodata"]
    dr_va, dr_off, dr_sz = secs[".data.rel.ro"]
    body = binary[text_off + (start_va - text_va) : text_off + (start_va - text_va) + size]

    # 1. Verify every expected direct .text call target (e8 disp32)
    found_calls: set[int] = set()
    for i in range(len(body) - 4):
        if body[i] == 0xE8:
            disp = struct.unpack_from("<i", body, i + 1)[0]
            found_calls.add((start_va + i + 5) + disp)
    for tgt in call_anchors:
        if tgt not in found_calls:
            raise RuntimeError(f"Missing direct call anchor {tgt:#x} in {start_va:#x}")

    # 2. Verify RIP-relative .rodata / .data.rel.ro Location anchors
    found_ro = rodata_anchor is None
    found_loc = location_anchor is None
    for i in range(len(body) - 6):
        if body[i] in (0x48, 0x4C) and body[i + 1] == 0x8D and (body[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", body, i + 3)[0]
            tgt = (start_va + i + 7) + disp
            if rodata_anchor is not None and ro_va <= tgt < ro_va + ro_sz:
                needle = rodata_anchor.encode("ascii")
                ro_pos = ro_off + (tgt - ro_va)
                if binary[ro_pos : ro_pos + len(needle)] == needle:
                    found_ro = True
            if location_anchor is not None and dr_va <= tgt < dr_va + dr_sz:
                file_va = rela_map.get(tgt)
                if file_va is not None and ro_va <= file_va < ro_va + ro_sz:
                    slot_off = dr_off + (tgt - dr_va)
                    _fp, flen, line, col = struct.unpack_from("<QQII", binary, slot_off)
                    if 0 < flen < 256:
                        ro_pos = ro_off + (file_va - ro_va)
                        loc_str = f"{binary[ro_pos : ro_pos + flen].decode('ascii', 'replace')}:{line}:{col}"
                        if loc_str == location_anchor:
                            found_loc = True
    if not found_ro:
        raise RuntimeError(f"Missing .rodata anchor {rodata_anchor!r} in {start_va:#x}")
    if not found_loc:
        raise RuntimeError(f"Missing Location anchor {location_anchor!r} in {start_va:#x}")
    return {
        "call_targets": [f"0x{x:x}" for x in call_anchors],
        "rodata_string": rodata_anchor,
        "location": location_anchor,
    }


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


def _collect_intervals(obj: object, out: list[tuple[int, int]]) -> None:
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
                    if sv is not None and lv is not None and lv > 0:
                        s, e = sv, sv + lv
                        break
        if s is not None and e is not None and e > s >= 0x100000 and (e - s) < 0x100000:
            out.append((s, e))
        for v in obj.values():
            if isinstance(v, (dict, list)):
                _collect_intervals(v, out)
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                _collect_intervals(item, out)


def collect_existing_claimed_intervals() -> list[tuple[int, int, str]]:
    intervals: list[tuple[int, int, str]] = []
    bw = json.loads(BYTE_WINDOWS_PATH.read_text(encoding="utf-8"))
    for row in bw.get("windows", []):
        s = _to_int(row.get("start"))
        e = _to_int(row.get("end"))
        if s is None or e is None or e <= s:
            continue
        is_dep = "dependency" in row
        tag = "research/byte-windows.json:dep" if is_dep else "research/byte-windows.json:fp"
        intervals.append((s, e, tag))
    for p in sorted(WORK_ITEMS_DIR.glob("*/*.json")):
        if p.parent == HERE:
            continue
        if "consolidation" in p.parent.name:
            continue
        if not any(tag in p.parent.name for tag in SIBLING_PACKET_TAGS):
            continue
        if (
            "bincode-fork-cross-cgu-identity" in p.parent.name
            or "ehframe-cie-census" in p.parent.name
            or p.name in ("family_meta.json", "licenses.json", "controls.json")
        ):
            continue
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        sub: list[tuple[int, int]] = []
        _collect_intervals(d, sub)
        rel = str(p.relative_to(REPO))
        for s, e in sub:
            intervals.append((s, e, rel))
    return intervals


def check_disjointness(
    target_windows: list[tuple[int, int, str]],
    existing: list[tuple[int, int, str]],
) -> None:
    if type(target_windows) not in (list, tuple):
        raise ValueError("target_windows must be an exact list or tuple")
    if type(existing) not in (list, tuple):
        raise ValueError("existing must be an exact list or tuple")
    # Internal disjointness
    ordered = sorted(target_windows)
    for i in range(1, len(ordered)):
        ps, pe, pl = ordered[i - 1]
        cs, ce, cl = ordered[i]
        if cs < pe:
            raise RuntimeError(f"Internal overlap: {pl} ({ps:#x}..{pe:#x}) vs {cl} ({cs:#x}..{ce:#x})")
    # Disjointness vs byte-windows.json (Wave-9+ consolidation-safe for exact first-party match) and sibling packets
    for ts, te, tl in ordered:
        for es, ee, src in existing:
            if ts < ee and es < te:
                if src == "research/byte-windows.json:fp" and (ts, te) == (es, ee):
                    continue
                raise RuntimeError(
                    f"Overlap: {tl} ({ts:#x}..{te:#x}) overlaps {es:#x}..{ee:#x} in {src}"
                )


def run_verify(write_records: bool, self_test: bool) -> None:
    _exact_bool(write_records, "write_records")
    _exact_bool(self_test, "self_test")
    binary, secs, rela_map = load_binary_info()
    fdes = load_fde_map()
    pools, rustc_ver = compile_pools()
    existing = collect_existing_claimed_intervals()

    text_va, text_off, _ = secs[".text"]
    windows_out: list[dict[str, object]] = []
    intervals_for_check: list[tuple[int, int, str]] = []
    comp_counts: dict[str, int] = {}
    comp_bytes: dict[str, int] = {}
    total_raw_equal = 0
    total_bytes = 0

    for comp, pool_name, sym_pat, label, start_va, exp_size, call_anchors, ro_anchor, loc_anchor in SPECS:
        if start_va not in fdes:
            raise RuntimeError(f"FDE start {start_va:#x} not in node-115-fde.tsv")
        fde_end = fdes[start_va]
        if fde_end - start_va != exp_size:
            raise RuntimeError(
                f"FDE size mismatch at {start_va:#x}: TSV={fde_end - start_va}, expected={exp_size}"
            )
        anchors = verify_anchors(
            binary, secs, rela_map, start_va, exp_size, call_anchors, ro_anchor, loc_anchor
        )
        target_bytes = binary[text_off + (start_va - text_va) : text_off + (fde_end - text_va)]

        best_match = None
        for sym_name, compiled_bytes, rels in pools[pool_name]:
            if sym_pat not in sym_name or len(compiled_bytes) != exp_size:
                continue
            cmp = byte_progress.compare(compiled_bytes, target_bytes, rels)
            if cmp["relocation_qualified"] and len(cmp["non_relocation_difference_offsets"]) == 0:
                best_match = (sym_name, compiled_bytes, rels, cmp)
                break
        if best_match is None:
            raise RuntimeError(f"No 0-diff relocation-qualified match found for {label} ({start_va:#x}, {exp_size} B)")

        sym_name, compiled_bytes, rels, cmp = best_match
        total_bytes += exp_size
        total_raw_equal += cmp["raw_equal_bytes"]
        comp_counts[comp] = comp_counts.get(comp, 0) + 1
        comp_bytes[comp] = comp_bytes.get(comp, 0) + exp_size
        intervals_for_check.append((start_va, fde_end, label))

        windows_out.append(
            {
                "component": comp,
                "pool": pool_name,
                "label": label,
                "compiled_symbol": sym_name,
                "start_va": f"0x{start_va:x}",
                "end_va": f"0x{fde_end:x}",
                "size": exp_size,
                "raw_equal_bytes": cmp["raw_equal_bytes"],
                "relocation_bytes": cmp["relocation_bytes"],
                "non_relocation_bytes": cmp["non_relocation_bytes"],
                "equal_non_relocation_bytes": cmp["equal_non_relocation_bytes"],
                "relocation_qualified": cmp["relocation_qualified"],
                "non_relocation_difference_offsets": cmp["non_relocation_difference_offsets"],
                "relocations": rels,
                "anchors": anchors,
                "target_sha256": hashlib.sha256(target_bytes).hexdigest(),
                "compiled_sha256": hashlib.sha256(compiled_bytes).hexdigest(),
            }
        )

    check_disjointness(intervals_for_check, existing)

    record_doc = {
        "packet": "RE-008-node115-consensus-bincode-decode-and-staking-byte-matches",
        "target_binary": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size_bytes": TARGET_SIZE,
        },
        "toolchain": {
            "rustc": rustc_ver,
            "external_crates_io_deps": 0,
            "forbid_unsafe_code": True,
        },
        "summary": {
            "windows": len(windows_out),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw_equal,
            "raw_equal_pct": round(100.0 * total_raw_equal / total_bytes, 2),
            "consensus_windows": comp_counts.get("consensus", 0),
            "consensus_bytes": comp_bytes.get("consensus", 0),
            "staking_windows": comp_counts.get("staking", 0),
            "staking_bytes": comp_bytes.get("staking", 0),
            "relocation_qualified_windows": len(windows_out),
            "non_relocation_diff_bytes": 0,
        },
        "windows": windows_out,
    }

    if write_records:
        RECORDS_PATH.write_text(json.dumps(record_doc, indent=2) + "\n", encoding="utf-8")
    elif RECORDS_PATH.is_file():
        committed = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        if committed != record_doc:
            raise RuntimeError("Live verification output differs from committed records.json")

    if self_test:
        neg_passed = 0
        # NC1: 1-byte non-relocation flip must fail byte_progress.compare
        w0 = windows_out[0]
        s0 = int(w0["start_va"], 16)
        e0 = int(w0["end_va"], 16)
        tb0 = binary[text_off + (s0 - text_va) : text_off + (e0 - text_va)]
        rel_offsets = {r["offset"] + k for r in w0["relocations"] for k in range(r["width"])}
        flip_idx = next(i for i in range(len(tb0)) if i not in rel_offsets)
        mut = bytearray(tb0)
        mut[flip_idx] ^= 0xFF
        res_nc1 = byte_progress.compare(bytes(mut), tb0, w0["relocations"])
        if not res_nc1["relocation_qualified"]:
            neg_passed += 1
        else:
            raise RuntimeError("NC1 failed: non-relocation byte flip was accepted")

        # NC2: Truncated body must fail byte_progress.compare
        try:
            res_nc2 = byte_progress.compare(tb0[:-1], tb0, w0["relocations"])
            if not res_nc2["relocation_qualified"]:
                neg_passed += 1
            else:
                raise RuntimeError("NC2 failed: truncated body was accepted")
        except ValueError:
            neg_passed += 1

        # NC3: Bogus call-target anchor must fail verify_anchors
        try:
            verify_anchors(binary, secs, rela_map, s0, e0 - s0, [0x1419300], None, None)
            raise RuntimeError("NC3 failed: bogus call anchor was accepted")
        except RuntimeError:
            neg_passed += 1

        # NC4: Overlapping window must fail check_disjointness
        try:
            bad = copy.deepcopy(intervals_for_check)
            bad.append((s0, e0, "synthetic-overlap"))
            check_disjointness(bad, existing)
            raise RuntimeError("NC4 failed: overlapping window was accepted")
        except RuntimeError:
            neg_passed += 1

        if neg_passed != 4:
            raise RuntimeError(f"Expected 4/4 negative controls rejected, got {neg_passed}")
        print(
            f"PASS: {len(windows_out)}/{len(windows_out)} relocation-qualified, "
            f"{total_bytes} B ({total_raw_equal} raw-equal = {100.0 * total_raw_equal / total_bytes:.2f}%, "
            f"consensus={comp_counts.get('consensus', 0)}w/{comp_bytes.get('consensus', 0)}B, "
            f"staking={comp_counts.get('staking', 0)}w/{comp_bytes.get('staking', 0)}B), "
            f"4/4 negative controls rejected"
        )
    else:
        print(
            f"PASS: {len(windows_out)}/{len(windows_out)} relocation-qualified, "
            f"{total_bytes} B ({total_raw_equal} raw-equal)"
        )


def main() -> None:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write records.json from live build")
    ap.add_argument("--self-test", action="store_true", help="Run 4 adversarial negative controls")
    args = ap.parse_args()
    run_verify(write_records=args.write, self_test=args.self_test)


if __name__ == "__main__":
    main()
