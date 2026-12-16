#!/usr/bin/env python3
"""Exhaustive static ELF verifier for RE-008-node115-consensus-closure."""

from __future__ import annotations

import argparse
import bisect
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
INVENTORY_PATH = REPO / "research" / "imported" / "hl-node-115.inventory.json"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032

CONSENSUS_PREFIX = b"node/src/consensus/"

FILE_TO_IMPL: dict[str, dict[str, object]] = {
    "node/src/consensus/config.rs": {
        "modules": [
            "src/node115-consensus/src/timeout_flow.rs",
            "src/node115-consensus-batch-floor/src/lib.rs",
        ],
        "packets": ["RE-008-node115-consensus-crate-map"],
    },
    "node/src/consensus/execution_state.rs": {
        "modules": [
            "src/node115-execution-history-selection/lib.rs",
            "src/node115-execution-order/lib.rs",
            "src/node115-execution-publication/lib.rs",
        ],
        "packets": ["RE-008-node115-consensus-crate-map"],
    },
    "node/src/consensus/heartbeat_tracker.rs": {
        "modules": ["src/node115-consensus/src/heartbeat.rs"],
        "packets": ["RE-008-node115-consensus-crate-map", "RE-008-node115-consensus-closure"],
    },
    "node/src/consensus/latency_samplers.rs": {
        "modules": ["src/node115-consensus/src/heartbeat.rs"],
        "packets": ["RE-008-node115-consensus-crate-map", "RE-008-node115-consensus-closure"],
    },
    "node/src/consensus/liner.rs": {
        "modules": ["src/node115-consensus/src/wire_codec.rs"],
        "packets": ["RE-008-node115-consensus-crate-map"],
    },
    "node/src/consensus/mempool.rs": {
        "modules": [
            "src/node115-consensus/src/commit.rs",
            "src/node115-consensus/src/voting.rs",
        ],
        "packets": [
            "RE-008-node115-hotstuff-vote-and-qc",
            "RE-008-node115-hotstuff-commit-and-quorum",
        ],
    },
    "node/src/consensus/network.rs": {
        "modules": [
            "src/node115-consensus/src/admission.rs",
            "src/node115-peer-address-admission/lib.rs",
        ],
        "packets": ["RE-008-node115-consensus-crate-map"],
    },
    "node/src/consensus/node_ips.rs": {
        "modules": ["src/node115-peer-address-admission/lib.rs"],
        "packets": ["RE-008-node115-consensus-crate-map"],
    },
    "node/src/consensus/rpc.rs": {
        "modules": ["src/node115-rpc-flat-materializer/src/lib.rs"],
        "packets": ["RE-008-node115-consensus-crate-map"],
    },
    "node/src/consensus/server.rs": {
        "modules": [
            "src/node115-consensus/src/round_progression.rs",
            "src/node115-consensus/src/timeout_flow.rs",
        ],
        "packets": ["RE-008-node115-round-progression", "RE-008-node115-consensus-crate-map"],
    },
    "node/src/consensus/signature_tracker.rs": {
        "modules": [
            "src/node115-consensus/src/voting.rs",
            "src/node115-vote-eligibility/src/lib.rs",
        ],
        "packets": ["RE-008-node115-hotstuff-vote-and-qc"],
    },
    "node/src/consensus/signed.rs": {
        "modules": [
            "src/node115-consensus/src/block_rules.rs",
            "src/node115-consensus/src/admission.rs",
        ],
        "packets": ["RE-008-node115-block-rules-and-tc-verify"],
    },
    "node/src/consensus/state.rs": {
        "modules": [
            "src/node115-consensus/src/round_progression.rs",
            "src/node115-consensus/src/commit.rs",
            "src/node115-consensus/src/voting.rs",
            "src/node115-consensus/src/wire_codec.rs",
        ],
        "packets": [
            "RE-008-node115-round-progression",
            "RE-008-node115-hotstuff-vote-and-qc",
            "RE-008-node115-hotstuff-commit-and-quorum",
        ],
    },
    "node/src/consensus/timer.rs": {
        "modules": [
            "src/node115-consensus/src/timeout_flow.rs",
            "src/node115-consensus-timer-conversion/src/lib.rs",
        ],
        "packets": ["RE-008-node115-round-progression"],
    },
    "node/src/consensus/types.rs": {
        "modules": [
            "src/node115-nested-certificate-decision/src/lib.rs",
            "src/node115-certificate-caller/src/lib.rs",
            "src/node115-certificate-long-sort/lib.rs",
        ],
        "packets": ["RE-008-node115-block-rules-and-tc-verify"],
    },
    "node/src/consensus/validator_set.rs": {
        "modules": [
            "src/node115-consensus/src/proposer.rs",
            "src/node115-consensus/src/round_progression.rs",
            "src/node115-validator-snapshot-publication/lib.rs",
        ],
        "packets": ["RE-008-node115-consensus-crate-map", "RE-008-node115-round-progression"],
    },
    "node/src/consensus/validator_stakes.rs": {
        "modules": [
            "src/node115-consensus/src/commit.rs",
            "src/node115-stake-predicate/src/lib.rs",
        ],
        "packets": ["RE-008-node115-hotstuff-commit-and-quorum"],
    },
}

BUSINESS_FDE_SPECS: list[tuple[str, int, str]] = [
    ("jailed_validators_lookup", 0x595C3A0, "src/node115-consensus/src/round_progression.rs"),
    ("tc_high_qc_select", 0x5960010, "src/node115-consensus/src/round_progression.rs"),
    ("timeout_quorum_and_amplify", 0x2E112F0, "src/node115-consensus/src/round_progression.rs"),
    ("local_timeout_broadcast", 0x2E154E0, "src/node115-consensus/src/round_progression.rs"),
    ("advance_round", 0x2E19920, "src/node115-consensus/src/round_progression.rs"),
    ("admit_signed_block_a", 0x57E8970, "src/node115-consensus/src/admission.rs"),
    ("admit_signed_block_b", 0x2786870, "src/node115-consensus/src/admission.rs"),
    ("admit_signed_timeout", 0x2786A20, "src/node115-consensus/src/admission.rs"),
    ("verify_block_rules", 0x59D6B80, "src/node115-consensus/src/block_rules.rs"),
    ("two_chain_commit_process_qc", 0x2E157C0, "src/node115-consensus/src/commit.rs"),
    ("register_block", 0x2E1DA10, "src/node115-consensus/src/commit.rs"),
    ("register_block_helper", 0x2E1F740, "src/node115-consensus/src/commit.rs"),
    ("strict_two_thirds_quorum_u128", 0x4D3E1A0, "src/node115-consensus/src/commit.rs"),
    ("vote_to_qc_aggregator", 0x2E08B90, "src/node115-consensus/src/commit.rs"),
    ("select_proposer", 0x595CB30, "src/node115-consensus/src/proposer.rs"),
    ("verify_tc_outer", 0x5960390, "src/node115-consensus/src/tc_verify.rs"),
    ("verify_tc_inner", 0x564B510, "src/node115-consensus/src/tc_verify.rs"),
    ("poll_timer_arms", 0x2CDCA20, "src/node115-consensus/src/timeout_flow.rs"),
    ("server_event_loop_timeout_counter", 0x2E098E0, "src/node115-consensus/src/timeout_flow.rs"),
    ("hotstuff_try_vote", 0x2E07A00, "src/node115-consensus/src/voting.rs"),
    ("hotstuff_process_qc_equiv", 0x2E08750, "src/node115-consensus/src/voting.rs"),
    ("hotstuff_qc_equiv_helper", 0x2E1FE30, "src/node115-consensus/src/voting.rs"),
    ("hotstuff_ancestor_walk", 0x2E20B00, "src/node115-consensus/src/voting.rs"),
    ("wire_signing_payload_encode", 0x5823DB0, "src/node115-consensus/src/wire_codec.rs"),
    ("try_propose_guards", 0x2E13EA0, "src/node115-consensus/src/wire_codec.rs"),
    ("heartbeat_record_bucket", 0x5A71E20, "src/node115-consensus/src/heartbeat.rs"),
    ("heartbeat_latency_ema_180s", 0x5A71EE0, "src/node115-consensus/src/heartbeat.rs"),
]

REGISTERED_CONSENSUS_PATHS = [
    "src/node115-weighted-fastfold",
    "src/node115-tree-next",
    "src/node115-rpc-flat-materializer",
    "src/node115-stake-predicate",
    "src/node115-adjacent-last",
    "src/node115-indirect-triplet-insert",
    "src/node115-execution-history-selection",
    "src/node115-certificate-caller",
    "src/node115-certificate-long-sort",
    "src/node115-consensus-batch-floor",
    "src/node115-consensus-timer-conversion",
    "src/node115-execution-order",
    "src/node115-execution-projection",
    "src/node115-execution-publication",
    "src/node115-nested-certificate-decision",
    "src/node115-peer-address-admission",
    "src/node115-validator-snapshot-publication",
    "src/node115-vote-eligibility",
    "src/node115-consensus",
]

TEXT_ANCHORS: list[tuple[str, int, int]] = [
    ("heartbeat_180s_window_0xb4", 0x5A71F08, 0x5A71F20),
    ("heartbeat_validator_latency_ema_lea", 0x5A7203C, 0x5A72056),
    ("quorum_128bit_3x_gt_2x", 0x4D3E2D0, 0x4D3E30D),
    ("two_chain_simd_genesis_guard", 0x2E15B9B, 0x2E15BBD),
    ("two_chain_consecutive_round_check", 0x2E15D12, 0x2E15D50),
    ("register_block_stale_tag3", 0x2E1DA72, 0x2E1DA88),
]

RODATA_STR_ANCHORS: list[tuple[str, int, str]] = [
    ("validator_latency_ema", 0x93B1D7, "validator_latency_ema"),
    ("qc_type_name", 0x938507, "Qc"),
    ("tc_type_name", 0x938509, "Tc"),
    ("tc_has_bad_qc", 0x93BF95, "Tc has bad qc"),
    ("failed_verify_qc_sig", 0x93BEE8, "Failed to verify qc signature"),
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
    _exact_list(BUSINESS_FDE_SPECS, "business fde specs")
    _exact_pinned(BUSINESS_FDE_SPECS, "business fde specs")
    _exact_bytes(CONSENSUS_PREFIX, "consensus prefix")
    _exact_path(FDE_TSV_PATH, "fde tsv path")
    _exact_dict(FILE_TO_IMPL, "file to impl")
    _exact_pinned(FILE_TO_IMPL, "file to impl")
    _exact_path(HERE, "here")
    _exact_path(INVENTORY_PATH, "inventory path")
    _exact_path(RECORDS_PATH, "records path")
    _exact_list(REGISTERED_CONSENSUS_PATHS, "registered consensus paths")
    _exact_pinned(REGISTERED_CONSENSUS_PATHS, "registered consensus paths")
    _exact_path(REPO, "repo")
    _exact_list(RODATA_STR_ANCHORS, "rodata str anchors")
    _exact_pinned(RODATA_STR_ANCHORS, "rodata str anchors")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_list(TEXT_ANCHORS, "text anchors")
    _exact_pinned(TEXT_ANCHORS, "text anchors")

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


def scan_consensus_locations(
    data: bytes, sections: dict[str, tuple[int, int, int]]
) -> dict[int, tuple[str, int, int]]:
    _exact_image_data(data, "data")
    _exact_dict(sections, "sections")
    ro_va, ro_off, ro_sz = sections[".rodata"]
    dr_va, dr_off, dr_sz = sections[".data.rel.ro"]
    _rela_va, rela_off, rela_sz = sections[".rela.dyn"]
    locs: dict[int, tuple[str, int, int]] = {}
    for off in range(rela_off, rela_off + rela_sz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (
            (r_info & 0xFFFFFFFF) == 8
            and dr_va <= r_offset < dr_va + dr_sz
            and ro_va <= r_addend < ro_va + ro_sz
        ):
            raw = data[ro_off + (r_addend - ro_va) : ro_off + (r_addend - ro_va) + 64]
            if raw.startswith(CONSENSUS_PREFIX):
                doff = dr_off + (r_offset - dr_va)
                slen, line, col = struct.unpack_from("<QII", data, doff + 8)
                if 20 <= slen <= 64 and 1 <= line <= 50000 and 1 <= col <= 500:
                    path_str = data[
                        ro_off + (r_addend - ro_va) : ro_off + (r_addend - ro_va) + slen
                    ].decode("ascii")
                    if path_str.endswith(".rs"):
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
    by_loc: dict[int, set[int]] = {lv: set() for lv in loc_vas}
    limit = len(text) - 7
    i = 0
    while i < limit:
        b0 = text[i]
        if (b0 == 0x48 or b0 == 0x4C) and text[i + 1] == 0x8D and (text[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", text, i + 3)[0]
            target = text_va + i + 7 + disp
            if target in by_loc:
                ins_va = text_va + i
                idx = bisect.bisect_right(fde_starts, ins_va) - 1
                if idx >= 0 and ordered_fdes[idx][0] <= ins_va < ordered_fdes[idx][1]:
                    by_loc[target].add(ordered_fdes[idx][0])
        i += 1
    return {lv: sorted(s) for lv, s in by_loc.items()}


def slice_va(data: bytes, sec: tuple[int, int, int], s: int, e: int) -> bytes:
    _exact_image_data(data, "data")
    if type(sec) is not tuple:
        raise ValueError("sec must be an exact tuple")
    _exact_int(s, "s", 1 << 512, -(1 << 512))
    _exact_int(e, "e", 1 << 512, -(1 << 512))
    va, off, sz = sec
    if not (va <= s <= e <= va + sz):
        raise AssertionError(f"VA 0x{s:x}..0x{e:x} outside section 0x{va:x}..0x{va+sz:x}")
    return data[off + (s - va) : off + (e - va)]


def inventory_consensus_files() -> list[str]:
    inv = json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))

    def walk(obj: object) -> list[str]:
        out: list[str] = []
        if isinstance(obj, str) and obj.endswith(".rs"):
            out.append(obj)
        elif isinstance(obj, list):
            for x in obj:
                out.extend(walk(x))
        elif isinstance(obj, dict):
            for v in obj.values():
                out.extend(walk(v))
        return out

    return sorted(p for p in set(walk(inv)) if p.startswith("consensus/"))


def build_records(
    data: bytes,
    sections: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
    ordered_fdes: list[tuple[int, int]],
) -> dict:
    _exact_image_data(data, "data")
    _exact_dict(sections, "sections")
    _exact_dict(fdes, "fdes")
    if type(ordered_fdes) not in (list, tuple):
        raise ValueError("ordered_fdes must be an exact list or tuple")
    text_sec = sections[".text"]
    ro_sec = sections[".rodata"]
    locs = scan_consensus_locations(data, sections)
    refs_by_loc = scan_location_referencing_fdes(data, sections, ordered_fdes, set(locs))
    inv_files = inventory_consensus_files()

    files_out = []
    all_loc_fde_starts: set[int] = set()
    for path in sorted({p for p, _l, _c in locs.values()}):
        flocs = sorted((va, ln, col) for va, (p, ln, col) in locs.items() if p == path)
        ffdes: set[int] = set()
        for va, _ln, _col in flocs:
            ffdes.update(refs_by_loc[va])
        all_loc_fde_starts.update(ffdes)
        files_out.append(
            {
                "path": path,
                "location_count": len(flocs),
                "locations": [
                    {
                        "va": f"0x{va:x}",
                        "line": ln,
                        "col": col,
                        "referencing_fdes": [f"0x{s:x}" for s in refs_by_loc[va]],
                    }
                    for va, ln, col in flocs
                ],
                "fde_count": len(ffdes),
                "fdes": [
                    {
                        "start_va": f"0x{s:x}",
                        "end_va": f"0x{fdes[s]:x}",
                        "size": fdes[s] - s,
                        "sha256": hashlib.sha256(slice_va(data, text_sec, s, fdes[s])).hexdigest(),
                    }
                    for s in sorted(ffdes)
                ],
                "implementation_modules": FILE_TO_IMPL[path]["modules"],
                "evidence_packets": FILE_TO_IMPL[path]["packets"],
            }
        )

    biz_out = []
    biz_starts: set[int] = set()
    for name, s, module in BUSINESS_FDE_SPECS:
        e = fdes[s]
        b = slice_va(data, text_sec, s, e)
        biz_starts.add(s)
        biz_out.append(
            {
                "name": name,
                "start_va": f"0x{s:x}",
                "end_va": f"0x{e:x}",
                "size": len(b),
                "sha256": hashlib.sha256(b).hexdigest(),
                "implementation_module": module,
            }
        )

    union_starts = all_loc_fde_starts | biz_starts

    text_out = []
    for name, s, e in TEXT_ANCHORS:
        b = slice_va(data, text_sec, s, e)
        text_out.append({"name": name, "start_va": f"0x{s:x}", "end_va": f"0x{e:x}", "size": len(b), "bytes_hex": b.hex()})

    ro_out = []
    for name, va, exp in RODATA_STR_ANCHORS:
        eb = exp.encode("ascii")
        got = slice_va(data, ro_sec, va, va + len(eb))
        if got != eb:
            raise AssertionError(f"rodata anchor {name} mismatch at 0x{va:x}: {got!r} != {eb!r}")
        ro_out.append({"name": name, "va": f"0x{va:x}", "length": len(eb), "text": exp})

    return {
        "schema_version": 1,
        "work_item": "RE-008-node115-consensus-closure",
        "component": "consensus",
        "target_binary": {
            "path": TARGET_REL,
            "size": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "inventory_cross_check": {
            "inventory_consensus_files": inv_files,
        },
        "registered_implementation_paths": REGISTERED_CONSENSUS_PATHS,
        "compiled_byte_identity_honest_summary": {
            "identity_gate_satisfied": False,
            "matched_fde_windows": 59,
            "matched_bytes": 9159,
            "packets": [
                {"packet": "RE-008-node115-consensus-staking-byte-matches", "consensus_windows": 31, "consensus_bytes": 775},
                {"packet": "RE-008-node115-consensus-staking-debug-byte-matches", "consensus_windows": 28, "consensus_bytes": 8384},
            ],
        },
        "summary": {
            "source_file_count": len(files_out),
            "total_locations": len(locs),
            "location_fde_count": len(all_loc_fde_starts),
            "location_fde_bytes": sum(fdes[s] - s for s in all_loc_fde_starts),
            "business_fde_count": len(biz_out),
            "business_fde_bytes": sum(fdes[s] - s for s in biz_starts),
            "combined_unique_fde_count": len(union_starts),
            "combined_unique_fde_bytes": sum(fdes[s] - s for s in union_starts),
            "text_anchors": len(text_out),
            "rodata_str_anchors": len(ro_out),
        },
        "files": files_out,
        "business_fdes": biz_out,
        "text_anchors": text_out,
        "rodata_str_anchors": ro_out,
    }


def verify_records(
    records: dict,
    data: bytes,
    sections: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
    ordered_fdes: list[tuple[int, int]],
    observed_locs: dict[int, tuple[str, int, int]],
    observed_refs: dict[int, list[int]],
) -> None:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    _exact_dict(sections, "sections")
    _exact_dict(fdes, "fdes")
    if type(ordered_fdes) not in (list, tuple):
        raise ValueError("ordered_fdes must be an exact list or tuple")
    _exact_dict(observed_locs, "observed_locs")
    _exact_dict(observed_refs, "observed_refs")
    tb = records["target_binary"]
    if len(data) != tb["size"] or hashlib.sha256(data).hexdigest() != tb["sha256"]:
        raise AssertionError("target binary identity mismatch")

    inv_files = inventory_consensus_files()
    if records["inventory_cross_check"]["inventory_consensus_files"] != inv_files:
        raise AssertionError("inventory consensus file list mismatch")
    if len(records["files"]) != len(inv_files):
        raise AssertionError("recorded files count != inventory consensus files count")

    for p in records["registered_implementation_paths"]:
        if not (REPO / p).is_dir():
            raise AssertionError(f"missing registered consensus implementation path {p}")

    text_sec = sections[".text"]
    ro_sec = sections[".rodata"]

    recorded_locs: dict[int, tuple[str, int, int]] = {}
    recorded_loc_fdes: set[int] = set()
    for fobj in records["files"]:
        path = fobj["path"]
        for m in fobj["implementation_modules"]:
            if not (REPO / m).is_file():
                raise AssertionError(f"missing mapped implementation module {m}")
        for loc in fobj["locations"]:
            va = int(loc["va"], 16)
            recorded_locs[va] = (path, int(loc["line"]), int(loc["col"]))
            expected_refs = [f"0x{s:x}" for s in observed_refs.get(va, [])]
            if loc["referencing_fdes"] != expected_refs:
                raise AssertionError(f"Location 0x{va:x} referencing FDEs mismatch")
        for fd in fobj["fdes"]:
            s = int(fd["start_va"], 16)
            e = int(fd["end_va"], 16)
            if fdes.get(s) != e or e - s != fd["size"]:
                raise AssertionError(f"Location FDE 0x{s:x} extent mismatch")
            if hashlib.sha256(slice_va(data, text_sec, s, e)).hexdigest() != fd["sha256"]:
                raise AssertionError(f"Location FDE 0x{s:x} sha256 mismatch")
            recorded_loc_fdes.add(s)

    if recorded_locs != observed_locs:
        raise AssertionError(f"recorded Locations ({len(recorded_locs)}) != observed ELF Locations ({len(observed_locs)})")

    observed_all_loc_fdes = {s for lst in observed_refs.values() for s in lst}
    if recorded_loc_fdes != observed_all_loc_fdes:
        raise AssertionError("recorded Location FDE set != observed ELF Location FDE set")

    biz_fdes: set[int] = set()
    for bf in records["business_fdes"]:
        s = int(bf["start_va"], 16)
        e = int(bf["end_va"], 16)
        if fdes.get(s) != e or e - s != bf["size"]:
            raise AssertionError(f"business FDE {bf['name']} extent mismatch")
        if hashlib.sha256(slice_va(data, text_sec, s, e)).hexdigest() != bf["sha256"]:
            raise AssertionError(f"business FDE {bf['name']} sha256 mismatch")
        if not (REPO / bf["implementation_module"]).is_file():
            raise AssertionError(f"missing implementation module {bf['implementation_module']}")
        biz_fdes.add(s)

    for ta in records["text_anchors"]:
        s = int(ta["start_va"], 16)
        e = int(ta["end_va"], 16)
        b = slice_va(data, text_sec, s, e)
        if len(b) != ta["size"] or b.hex() != ta["bytes_hex"]:
            raise AssertionError(f"text anchor {ta['name']} mismatch")

    for ra in records["rodata_str_anchors"]:
        va = int(ra["va"], 16)
        eb = ra["text"].encode("ascii")
        if len(eb) != ra["length"] or slice_va(data, ro_sec, va, va + len(eb)) != eb:
            raise AssertionError(f"rodata anchor {ra['name']} mismatch")

    union_fdes = recorded_loc_fdes | biz_fdes
    sm = records["summary"]
    if (
        sm["source_file_count"] != len(inv_files)
        or sm["total_locations"] != len(observed_locs)
        or sm["location_fde_count"] != len(recorded_loc_fdes)
        or sm["business_fde_count"] != len(biz_fdes)
        or sm["combined_unique_fde_count"] != len(union_starts := union_fdes)
        or sm["combined_unique_fde_bytes"] != sum(fdes[s] - s for s in union_starts)
    ):
        raise AssertionError("summary totals mismatch")


def run_negative_controls(
    records: dict,
    data: bytes,
    sections: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
    ordered_fdes: list[tuple[int, int]],
    observed_locs: dict[int, tuple[str, int, int]],
    observed_refs: dict[int, list[int]],
) -> int:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    _exact_dict(sections, "sections")
    _exact_dict(fdes, "fdes")
    if type(ordered_fdes) not in (list, tuple):
        raise ValueError("ordered_fdes must be an exact list or tuple")
    _exact_dict(observed_locs, "observed_locs")
    _exact_dict(observed_refs, "observed_refs")
    def mut_drop_location(r: dict) -> None:
        r["files"][0]["locations"].pop()

    def mut_bad_biz_sha(r: dict) -> None:
        r["business_fdes"][0]["sha256"] = "0" * 64

    def mut_bad_text(r: dict) -> None:
        h = r["text_anchors"][0]["bytes_hex"]
        r["text_anchors"][0]["bytes_hex"] = ("ff" if not h.startswith("ff") else "00") + h[2:]

    def mut_bad_rodata(r: dict) -> None:
        r["rodata_str_anchors"][0]["text"] = "wrong_latency_key_xxx"

    rejected = 0
    for name, fn in [
        ("drop_location", mut_drop_location),
        ("bad_biz_sha", mut_bad_biz_sha),
        ("bad_text_anchor", mut_bad_text),
        ("bad_rodata_anchor", mut_bad_rodata),
    ]:
        mutated = copy.deepcopy(records)
        fn(mutated)
        try:
            verify_records(mutated, data, sections, fdes, ordered_fdes, observed_locs, observed_refs)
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
    sections = parse_elf_sections(data)
    fdes, ordered_fdes = load_fde_index()
    observed_locs = scan_consensus_locations(data, sections)
    observed_refs = scan_location_referencing_fdes(data, sections, ordered_fdes, set(observed_locs))

    if args.write:
        records = build_records(data, sections, fdes, ordered_fdes)
        RECORDS_PATH.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    else:
        records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))

    verify_records(records, data, sections, fdes, ordered_fdes, observed_locs, observed_refs)
    sm = records["summary"]
    msg = (
        f"PASS: {sm['source_file_count']}/{sm['source_file_count']} node/src/consensus files, "
        f"{sm['total_locations']}/{sm['total_locations']} Locations, "
        f"{sm['location_fde_count']} Location FDEs ({sm['location_fde_bytes']} B), "
        f"{sm['business_fde_count']} business FDEs ({sm['business_fde_bytes']} B), "
        f"{sm['combined_unique_fde_count']} unique FDEs ({sm['combined_unique_fde_bytes']} B), "
        f"{sm['text_anchors']} text + {sm['rodata_str_anchors']} rodata anchors verified"
    )
    if args.self_test:
        neg = run_negative_controls(records, data, sections, fdes, ordered_fdes, observed_locs, observed_refs)
        msg += f", {neg}/{neg} negative controls rejected"
    print(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
