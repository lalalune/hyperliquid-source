#!/usr/bin/env python3
"""Verify 17 strictly disjoint pure first-party node #115 l1-shared and action-wire business-logic FDEs (3,426 B)."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
import byte_progress as bp  # noqa: E402

BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV_PATH = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_PATH = REPO_ROOT / "research" / "byte-windows.json"
WORK_ITEMS_DIR = REPO_ROOT / "research" / "work-items"
STD_LOGIC_DIR = PACKET_DIR / "std_logic"
JEM_SERDE_DIR = PACKET_DIR / "jem_serde"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
LICENSES_PATH = PACKET_DIR / "licenses.json"

EXPECTED_BINARY_PATH = "artifacts/node/115/hl-node"
EXPECTED_BINARY_SIZE = 105_896_032
EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
RODATA_VA = 0x430400
RODATA_OFF = 0x430400
RODATA_SZ = 0x76E640
DATA_REL_RO_VA = 0x63F2BA0
DATA_REL_RO_OFF = 0x63F0BA0
DATA_REL_RO_SZ = 0xFC000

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

FORBIDDEN_SYMBOL_TOKENS = (
    "drop_in_place",
    "core::",
    "alloc::",
    "std::",
    "hashbrown",
    "serde_json",
    "rmp_serde",
    "simd_contains",
    "call_once_force",
    "write_fmt",
)

# 17 strictly disjoint pure first-party business-logic FDEs (3,426 B):
# (component, pool_kind, window_id, label, start_va, end_va, symbol_hint, anchor_kind, anchor_value)
WINDOW_SPECS: list[tuple[str, str, str, str, int, int, str, str, str]] = [
    # l1-shared (7 FDEs = 2,023 B)
    (
        "l1-shared",
        "std_logic",
        "node115-action-logic-hl-funding-cost",
        "hyperliquidity::funding_cost",
        0x38BCB80,
        0x38BCBEE,
        "e2b_hyperliquidity_funding_cost",
        "instr_hex",
        "49bafeffffffffffff7f",
    ),
    (
        "l1-shared",
        "std_logic",
        "node115-action-logic-chain-ext-config",
        "ChainExt::chain_config",
        0x46F3FC0,
        0x46F40B0,
        "e2b_chain_ext_config",
        "location",
        "l1/src/chain_ext.rs:109:29",
    ),
    (
        "l1-shared",
        "std_logic",
        "node115-action-logic-nonce-expanded-set-b",
        "nonce_set::is_expanded_set_b",
        0x421A3C0,
        0x421A51B,
        "e2b_nonce_set_expanded_set_b",
        "rodata_simd_hex",
        "2e3d94f0562703b25c83308a05046dda",
    ),
    (
        "l1-shared",
        "std_logic",
        "node115-action-logic-nonce-expanded-set-a",
        "nonce_set::is_expanded_set_a",
        0x421A520,
        0x421A67B,
        "e2b_nonce_set_expanded_set_a",
        "rodata_simd_hex",
        "010461c14e146ac35fe42271bdc1134e",
    ),
    (
        "l1-shared",
        "jem_serde",
        "node115-action-logic-nonce-set-de-json-1",
        "<NonceSet as Deserialize>::deserialize (json #1)",
        0x2923DA0,
        0x2923EE1,
        "NonceSet",
        "location",
        "l1/src/nonce_set.rs:141:13",
    ),
    (
        "l1-shared",
        "jem_serde",
        "node115-action-logic-nonce-set-de-json-2",
        "<NonceSet as Deserialize>::deserialize (json #2)",
        0x4227E90,
        0x4227FD1,
        "NonceSet",
        "location",
        "l1/src/nonce_set.rs:141:13",
    ),
    (
        "l1-shared",
        "jem_serde",
        "node115-action-logic-nonce-set-de-rmp-1",
        "<NonceSet as Deserialize>::deserialize (rmp)",
        0x4227D30,
        0x4227E81,
        "NonceSet",
        "location",
        "l1/src/nonce_set.rs:141:13",
    ),
    # action-wire (6 FDEs = 1,104 B)
    (
        "action-wire",
        "std_logic",
        "node115-action-logic-withdraw3-send-1",
        "Withdraw3Action::send_to_exchange (#1)",
        0x246CD10,
        0x246CDC8,
        "e2b_withdraw3_or_vault_transfer_send",
        "location",
        "l1/src/action/withdraw3.rs:17:22",
    ),
    (
        "action-wire",
        "std_logic",
        "node115-action-logic-withdraw3-send-2",
        "Withdraw3Action::send_to_exchange (#2)",
        0x59DA3E0,
        0x59DA498,
        "e2b_withdraw3_or_vault_transfer_send",
        "location",
        "l1/src/action/withdraw3.rs:17:22",
    ),
    (
        "action-wire",
        "std_logic",
        "node115-action-logic-withdraw3-send-3",
        "Withdraw3Action::send_to_exchange (#3)",
        0x59DA4A0,
        0x59DA558,
        "e2b_withdraw3_or_vault_transfer_send",
        "location",
        "l1/src/action/withdraw3.rs:17:22",
    ),
    (
        "action-wire",
        "std_logic",
        "node115-action-logic-vault-transfer-send-1",
        "VaultTransferAction::send_to_exchange (#1)",
        0x283C6B0,
        0x283C768,
        "e2b_withdraw3_or_vault_transfer_send",
        "location",
        "l1/src/action/vault_transfer.rs:27:18",
    ),
    (
        "action-wire",
        "std_logic",
        "node115-action-logic-vault-transfer-send-2",
        "VaultTransferAction::send_to_exchange (#2)",
        0x532F980,
        0x532FA38,
        "e2b_withdraw3_or_vault_transfer_send",
        "location",
        "l1/src/action/vault_transfer.rs:27:18",
    ),
    (
        "action-wire",
        "std_logic",
        "node115-action-logic-vault-transfer-send-3",
        "VaultTransferAction::send_to_exchange (#3)",
        0x532FA40,
        0x532FAF8,
        "e2b_withdraw3_or_vault_transfer_send",
        "location",
        "l1/src/action/vault_transfer.rs:27:18",
    ),
    # action-wire: delayed-action & enum classification methods (4 FDEs = 299 B; l1/action/* & l1/action_delayer.rs)
    (
        "action-wire",
        "std_logic",
        "node115-action-logic-action-delay-priority",
        "Action::delay_priority",
        0x36C2FA0,
        0x36C2FF1,
        "e2b_action_delay_priority",
        "rodata_jmptbl",
        "0x79ab60:92",
    ),
    (
        "action-wire",
        "std_logic",
        "node115-action-logic-action-is-not-exempt",
        "Action::is_not_exempt",
        0x36C3000,
        0x36C3028,
        "e2b_action_is_not_exempt",
        "rodata_jmptbl",
        "0x79acd0:92",
    ),
    (
        "action-wire",
        "std_logic",
        "node115-action-logic-action-is-alo-only",
        "Action::is_alo_only",
        0x36C5680,
        0x36C5711,
        "e2b_action_is_alo_only",
        "rodata_jmptbl",
        "0x79b400:92",
    ),
    (
        "action-wire",
        "std_logic",
        "node115-action-logic-batch-modify-delay-secs",
        "BatchModifyAction::delay_secs",
        0x37B9BA0,
        0x37B9BC1,
        "e2b_batch_modify_delay_secs",
        "instr_hex",
        "837e5003",
    ),
]

RODATA_STRINGS = [
    ("chain_ext_invalid_chain", 0x7DE6A6, "invalid chain"),
    ("nonce_set_de_name", 0x7C9582, "NonceSetDe"),
    ("nonce_set_invariant", 0x7C958C, "nonce invariant"),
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
    _exact_path(BODIES_PATH, "bodies path")
    _exact_path(BYTE_WINDOWS_PATH, "byte windows path")
    _exact_int(DATA_REL_RO_OFF, "data rel ro off", 1 << 512, -(1 << 512))
    _exact_int(DATA_REL_RO_SZ, "data rel ro sz", 1 << 512, -(1 << 512))
    _exact_int(DATA_REL_RO_VA, "data rel ro va", 1 << 512, -(1 << 512))
    _exact_str(EXPECTED_BINARY_PATH, "expected binary path")
    _exact_str(EXPECTED_BINARY_SHA256, "expected binary sha256")
    _exact_int(EXPECTED_BINARY_SIZE, "expected binary size", 1 << 512, -(1 << 512))
    _exact_path(FDE_TSV_PATH, "fde tsv path")
    _exact_tuple(FORBIDDEN_SYMBOL_TOKENS, "forbidden symbol tokens")
    _exact_pinned(FORBIDDEN_SYMBOL_TOKENS, "forbidden symbol tokens")
    _exact_path(JEM_SERDE_DIR, "jem serde dir")
    _exact_path(LICENSES_PATH, "licenses path")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO_ROOT, "repo root")
    _exact_int(RODATA_OFF, "rodata off", 1 << 512, -(1 << 512))
    _exact_list(RODATA_STRINGS, "rodata strings")
    _exact_pinned(RODATA_STRINGS, "rodata strings")
    _exact_int(RODATA_SZ, "rodata sz", 1 << 512, -(1 << 512))
    _exact_int(RODATA_VA, "rodata va", 1 << 512, -(1 << 512))
    _exact_tuple(SIBLING_PACKET_TAGS, "sibling packet tags")
    _exact_pinned(SIBLING_PACKET_TAGS, "sibling packet tags")
    _exact_path(STD_LOGIC_DIR, "std logic dir")
    _exact_int(TEXT_OFF, "text off", 1 << 512, -(1 << 512))
    _exact_int(TEXT_VA, "text va", 1 << 512, -(1 << 512))
    _exact_path(TOOLS_DIR, "tools dir")
    _exact_list(WINDOW_SPECS, "window specs")
    _exact_pinned(WINDOW_SPECS, "window specs")
    _exact_path(WORK_ITEMS_DIR, "work items dir")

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


def extract_obj_functions(
    obj: bytes, filter_fn
) -> list[tuple[str, bytes, list[dict[str, int]]]]:
    _exact_image_data(obj, "obj")
    _exact_callable(filter_fn, "filter_fn")
    secs = parse_elf_sections(obj)
    if not secs:
        return []
    relas_by_sec: dict[int, list[dict[str, int]]] = {}
    for s in secs:
        if s[2] == 4:  # SHT_RELA
            rs: list[dict[str, int]] = []
            for o in range(s[4], s[4] + s[5], 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", obj, o)
                r_kind = r_info & 0xFFFFFFFF
                rs.append(
                    {
                        "offset": int(r_offset),
                        "width": 8 if r_kind == 1 else 4,
                        "kind": int(r_kind),
                        "addend": int(r_addend),
                    }
                )
            rs.sort(key=lambda r: r["offset"])
            relas_by_sec[s[7]] = rs

    out: list[tuple[str, bytes, list[dict[str, int]]]] = []
    for idx, name, sh_type, _sh_addr, sh_offset, sh_size, _sh_link, _sh_info in secs:
        if sh_type != 1 or not name.startswith(".text.") or sh_size == 0:
            continue
        if not filter_fn(name):
            continue
        body = obj[sh_offset : sh_offset + sh_size]
        rels = [r for r in relas_by_sec.get(idx, []) if 0 <= r["offset"] < sh_size]
        out.append((name, body, rels))
    return out


def is_forbidden_symbol(sym: str) -> bool:
    _exact_str(sym, "sym")
    if any(tok in sym for tok in FORBIDDEN_SYMBOL_TOKENS):
        return True
    if "drop_in_place" in sym:
        return True
    if not (
        "e2b_" in sym
        or ("action_logic_jem_serde" in sym and "NonceSet" in sym and "deserialize" in sym)
    ):
        return True
    return False


def compile_sources(
    jem_target_dir: Path | None = None,
) -> tuple[dict[str, list[tuple[str, bytes, list[dict[str, int]]]]], str]:
    if jem_target_dir is not None:
        _exact_path(jem_target_dir, "jem_target_dir")
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    pools: dict[str, list[tuple[str, bytes, list[dict[str, int]]]]] = {
        "std_logic": [],
        "jem_serde": [],
    }

    with tempfile.TemporaryDirectory(prefix="node115_action_std_") as td:
        tmp = Path(td)
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-name", "e2b_lib",
                "--crate-type=lib", "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "lto=thin", str(STD_LOGIC_DIR / "e2b_lib.rs"),
                "-o", str(tmp / "libe2b_lib.rlib"),
            ],
            cwd=tmp,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-name", "action_logic_std",
                "--extern", f"e2b_lib={tmp / 'libe2b_lib.rlib'}",
                "-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "lto=thin",
                "-C", "save-temps", str(STD_LOGIC_DIR / "main.rs"),
                "-o", str(tmp / "action_logic_std"),
            ],
            cwd=tmp,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for obj_path in sorted(tmp.glob("*.rcgu.o")):
            pools["std_logic"].extend(
                extract_obj_functions(obj_path.read_bytes(), lambda n: "e2b_" in n)
            )

    tdir = jem_target_dir or Path(
        os.environ.get(
            "ACTION_LOGIC_JEM_TARGET_DIR",
            str(REPO_ROOT / "work" / "target" / "action-logic-jem-serde"),
        )
    )
    deps_dir = tdir / "release" / "deps"
    if deps_dir.exists():
        for old_o in deps_dir.glob("action_logic_jem_serde-*.o"):
            old_o.unlink()

    with tempfile.TemporaryDirectory(prefix="node115_action_jem_") as jtd:
        jroot = Path(jtd)
        (jroot / "src").mkdir(parents=True)
        for rel in ("Cargo.toml", "Cargo.lock", "src/main.rs"):
            (jroot / rel).write_bytes((JEM_SERDE_DIR / rel).read_bytes())

        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(tdir)
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "4")
        env["RUSTFLAGS"] = "-C save-temps"
        subprocess.run(
            [
                "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                "--manifest-path", str(jroot / "Cargo.toml"),
            ],
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    for obj_path in sorted(deps_dir.glob("action_logic_jem_serde-*.o")):
        pools["jem_serde"].extend(
            extract_obj_functions(
                obj_path.read_bytes(),
                lambda n: "action_logic_jem_serde" in n and "NonceSet" in n and "deserialize" in n,
            )
        )

    if not pools["std_logic"] or not pools["jem_serde"]:
        raise AssertionError("ThinLTO build produced empty function pool")
    return pools, ver


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def load_rela_dyn_map(binary: bytes) -> dict[int, int]:
    _exact_image_data(binary, "binary")
    secs = parse_elf_sections(binary)
    rela_map: dict[int, int] = {}
    for _idx, name, _st, _addr, sh_offset, sh_size, _l, _i in secs:
        if name == ".rela.dyn":
            for o in range(sh_offset, sh_offset + sh_size, 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", binary, o)
                if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
                    rela_map[r_offset] = r_addend
            break
    return rela_map


def verify_anchor(
    binary: bytes,
    rela_map: dict[int, int],
    start: int,
    end: int,
    anchor_kind: str,
    anchor_value: str,
) -> None:
    _exact_image_data(binary, "binary")
    _exact_dict(rela_map, "rela_map")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    _exact_str(anchor_kind, "anchor_kind")
    _exact_str(anchor_value, "anchor_value")
    tbytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (end - TEXT_VA)]
    if anchor_kind == "instr_hex":
        needle = bytes.fromhex(anchor_value)
        if needle not in tbytes:
            raise AssertionError(f"instr_hex anchor {anchor_value!r} missing in 0x{start:x}..0x{end:x}")
        return

    if anchor_kind == "location":
        for i in range(len(tbytes) - 7):
            if tbytes[i] in (0x48, 0x4C) and tbytes[i + 1] == 0x8D and (tbytes[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", tbytes, i + 3)[0]
                tgt = (start + i + 7) + disp
                if DATA_REL_RO_VA <= tgt < DATA_REL_RO_VA + DATA_REL_RO_SZ and tgt in rela_map:
                    file_va = rela_map[tgt]
                    if RODATA_VA <= file_va < RODATA_VA + RODATA_SZ:
                        slot_off = DATA_REL_RO_OFF + (tgt - DATA_REL_RO_VA)
                        _fp, flen, line, col = struct.unpack_from("<QQII", binary, slot_off)
                        if 0 < flen < 256:
                            ro_off = RODATA_OFF + (file_va - RODATA_VA)
                            loc_str = f"{binary[ro_off : ro_off + flen].decode('ascii', 'replace')}:{line}:{col}"
                            if loc_str == anchor_value:
                                return
        raise AssertionError(f"location anchor {anchor_value!r} not found in 0x{start:x}")

    if anchor_kind == "rodata_simd_hex":
        needle = bytes.fromhex(anchor_value)
        for i in range(len(tbytes) - 8):
            # 66 0f 74 modrm disp32 (pcmpeqb xmm, [rip+disp32])
            if tbytes[i : i + 3] == b"\x66\x0f\x74" and (tbytes[i + 3] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", tbytes, i + 4)[0]
                tgt = (start + i + 8) + disp
                if RODATA_VA <= tgt < RODATA_VA + RODATA_SZ:
                    ro_off = RODATA_OFF + (tgt - RODATA_VA)
                    if binary[ro_off : ro_off + len(needle)] == needle:
                        return
        raise AssertionError(f"rodata_simd_hex anchor {anchor_value!r} not found in 0x{start:x}")

    if anchor_kind == "rodata_jmptbl":
        va_s, count_s = anchor_value.split(":")
        jt_va = int(va_s, 16)
        count = int(count_s)
        found_ref = False
        for i in range(len(tbytes) - 7):
            if tbytes[i] in (0x48, 0x4C) and tbytes[i + 1] == 0x8D and (tbytes[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", tbytes, i + 3)[0]
                if (start + i + 7) + disp == jt_va:
                    found_ref = True
                    break
        if not found_ref:
            raise AssertionError(f"rodata_jmptbl ref 0x{jt_va:x} not found in 0x{start:x}")
        ro_off = RODATA_OFF + (jt_va - RODATA_VA)
        for idx in range(count):
            rel = struct.unpack_from("<i", binary, ro_off + idx * 4)[0]
            dst = jt_va + rel
            if not (start <= dst < end):
                raise AssertionError(
                    f"rodata_jmptbl 0x{jt_va:x}[{idx}] -> 0x{dst:x} outside 0x{start:x}..0x{end:x}"
                )
        return

    raise AssertionError(f"unknown anchor_kind: {anchor_kind}")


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
            ("node115_start", "node115_end"),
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


def check_disjointness(windows: list[dict]) -> None:
    _exact_list(windows, "windows")
    # 1. Internal strict disjointness
    intervals = sorted((int(w["start_va"], 16), int(w["end_va"], 16), w["id"]) for w in windows)
    for (s1, e1, id1), (s2, e2, id2) in zip(intervals, intervals[1:]):
        if s2 < e1:
            raise AssertionError(f"internal overlap: {id1} 0x{s1:x}..0x{e1:x} vs {id2} 0x{s2:x}..0x{e2:x}")

    # 2. Wave-7 consolidation-safe check against research/byte-windows.json
    bw = json.loads(BYTE_WINDOWS_PATH.read_text(encoding="utf-8"))
    for ew in bw.get("windows", []):
        bs = _to_int(ew.get("start"))
        be = _to_int(ew.get("end"))
        if bs is None or be is None:
            continue
        is_dep = "dependency" in ew
        for s, e, wid in intervals:
            if s < be and bs < e:
                if (
                    not is_dep
                    and (s, e) == (bs, be)
                    and str(ew.get("id", "")).startswith(("node115-action-logic-", "node115-fp-w"))
                ):
                    continue
                raise AssertionError(
                    f"overlap with research/byte-windows.json ({'dep' if is_dep else 'fp'}): "
                    f"{wid} 0x{s:x}..0x{e:x} vs 0x{bs:x}..0x{be:x} ({ew.get('id')})"
                )

    # 3. Exhaustive sibling compiled-byte / census packet check across all VA key spellings
    own_name = PACKET_DIR.name
    for jpath in sorted(WORK_ITEMS_DIR.glob("*/*.json")):
        pkt = jpath.parent.name
        if pkt == own_name or not any(tag in pkt for tag in SIBLING_PACKET_TAGS):
            continue
        sib_intervals: list[tuple[int, int]] = []
        _collect_json_intervals(json.loads(jpath.read_text(encoding="utf-8")), sib_intervals)
        for bs, be in sib_intervals:
            for s, e, wid in intervals:
                if s < be and bs < e:
                    if (
                        pkt.startswith("RE-001-node115-first-party-wave")
                        and pkt.endswith("-consolidation")
                        and (s, e) == (bs, be)
                    ):
                        continue
                    raise AssertionError(
                        f"overlap with sibling packet {pkt}: {wid} 0x{s:x}..0x{e:x} vs 0x{bs:x}..0x{be:x}"
                    )


def build_records_and_bodies(
    binary: bytes, fdes: dict[int, int], rela_map: dict[int, int], jem_target_dir: Path | None = None
) -> tuple[dict, bytes]:
    _exact_image_data(binary, "binary")
    _exact_dict(fdes, "fdes")
    _exact_dict(rela_map, "rela_map")
    if jem_target_dir is not None:
        _exact_path(jem_target_dir, "jem_target_dir")
    pools, rustc_ver = compile_sources(jem_target_dir=jem_target_dir)

    windows: list[dict] = []
    bodies = bytearray()
    by_comp: dict[str, dict[str, int]] = {}
    total_raw = 0
    raw_equal_windows = 0

    for comp, pool_kind, wid, label, start, end, sym_hint, anchor_kind, anchor_val in WINDOW_SPECS:
        size = end - start
        if fdes.get(start) != end:
            raise AssertionError(f"FDE mismatch for {wid}: 0x{start:x}..0x{end:x}")
        verify_anchor(binary, rela_map, start, end, anchor_kind, anchor_val)
        target_bytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (end - TEXT_VA)]

        best = None
        for sym, cbytes, rels in pools[pool_kind]:
            if len(cbytes) != size or sym_hint not in sym or is_forbidden_symbol(sym):
                continue
            try:
                cmp = bp.compare(cbytes, target_bytes, rels)
            except ValueError:
                continue
            if not cmp["relocation_qualified"]:
                continue
            raw_eq = cmp["raw_equal_bytes"]
            if best is None or raw_eq > best[3]:
                best = (sym, cbytes, rels, raw_eq, cmp)

        if best is None:
            raise AssertionError(f"No 0-diff byte_progress match for {wid} 0x{start:x}..0x{end:x} ({size} B)")

        sym, cbytes, rels, raw_eq, cmp = best
        body_off = len(bodies)
        bodies.extend(cbytes)
        total_raw += raw_eq
        if raw_eq == size:
            raw_equal_windows += 1

        cstats = by_comp.setdefault(comp, {"windows": 0, "bytes": 0, "raw_equal_bytes": 0})
        cstats["windows"] += 1
        cstats["bytes"] += size
        cstats["raw_equal_bytes"] += raw_eq

        windows.append(
            {
                "id": wid,
                "component": comp,
                "pool": pool_kind,
                "label": label,
                "start_va": f"0x{start:x}",
                "end_va": f"0x{end:x}",
                "size": size,
                "body_offset": body_off,
                "raw_equal_bytes": raw_eq,
                "raw_equal": cmp["raw_equal"],
                "relocation_bytes": cmp["relocation_bytes"],
                "non_relocation_bytes": cmp["non_relocation_bytes"],
                "relocations": rels,
                "compiled_section": sym,
                "target_sha256": hashlib.sha256(target_bytes).hexdigest(),
                "compiled_sha256": hashlib.sha256(cbytes).hexdigest(),
                "anchor_kind": anchor_kind,
                "anchor": anchor_val,
            }
        )

    rec = {
        "schema_version": 1,
        "work_item": "RE-010-node115-action-logic-byte-matches",
        "target_binary": {
            "path": EXPECTED_BINARY_PATH,
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "toolchain": {
            "rustc_version": rustc_ver,
            "edition": "2021",
            "profile": "opt-level=3, overflow-checks=true, lto=thin",
            "jem_allocator": "tikv-jemallocator = \"=0.6.0\"",
        },
        "bodies_file": "bodies.bin",
        "bodies_sha256": hashlib.sha256(bytes(bodies)).hexdigest(),
        "rodata_strings": [
            {"name": name, "va": f"0x{va:x}", "ascii": txt}
            for name, va, txt in RODATA_STRINGS
        ],
        "summary": {
            "windows": len(windows),
            "total_bytes": len(bodies),
            "raw_equal_bytes": total_raw,
            "raw_equal_windows": raw_equal_windows,
            "relocation_qualified_windows": len(windows),
            "by_component": by_comp,
        },
        "windows": windows,
    }
    return rec, bytes(bodies)


def verify_records(
    records: dict,
    bodies: bytes,
    binary: bytes,
    fdes: dict[int, int],
    rela_map: dict[int, int],
) -> None:
    _exact_dict(records, "records")
    _exact_image_data(bodies, "bodies")
    _exact_image_data(binary, "binary")
    _exact_dict(fdes, "fdes")
    _exact_dict(rela_map, "rela_map")
    tb = records["target_binary"]
    if len(binary) != tb["size"] or tb["size"] != EXPECTED_BINARY_SIZE:
        raise AssertionError("target binary size mismatch")
    actual_sha = hashlib.sha256(binary).hexdigest()
    if actual_sha != tb["sha256"] or tb["sha256"] != EXPECTED_BINARY_SHA256:
        raise AssertionError("target binary sha256 mismatch")
    if hashlib.sha256(bodies).hexdigest() != records["bodies_sha256"]:
        raise AssertionError("bodies_sha256 mismatch")

    for rs in records["rodata_strings"]:
        va = int(rs["va"], 16)
        want = rs["ascii"].encode("ascii")
        if not (RODATA_VA <= va and va + len(want) <= RODATA_VA + RODATA_SZ):
            raise AssertionError(f"rodata string out of bounds: {rs['name']}")
        got = binary[RODATA_OFF + (va - RODATA_VA) : RODATA_OFF + (va - RODATA_VA) + len(want)]
        if got != want:
            raise AssertionError(f"rodata string mismatch for {rs['name']}: {got!r} != {want!r}")

    windows = records["windows"]
    check_disjointness(windows)

    tot_bytes = tot_raw = raw_wins = 0
    by_comp: dict[str, dict[str, int]] = {}
    for w in windows:
        start = int(w["start_va"], 16)
        end = int(w["end_va"], 16)
        size = int(w["size"])
        boff = int(w["body_offset"])
        if end - start != size or fdes.get(start) != end:
            raise AssertionError(f"FDE mismatch for {w['id']}: 0x{start:x}..0x{end:x}")
        if w["component"] not in ("l1-shared", "action-wire"):
            raise AssertionError(f"unexpected component: {w['component']}")
        if is_forbidden_symbol(w["compiled_section"]):
            raise AssertionError(f"forbidden non-first-party symbol: {w['compiled_section']}")

        verify_anchor(binary, rela_map, start, end, w["anchor_kind"], w["anchor"])

        target_bytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (end - TEXT_VA)]
        if hashlib.sha256(target_bytes).hexdigest() != w["target_sha256"]:
            raise AssertionError(f"target_sha256 mismatch for {w['id']}")

        cbytes = bodies[boff : boff + size]
        if len(cbytes) != size or hashlib.sha256(cbytes).hexdigest() != w["compiled_sha256"]:
            raise AssertionError(f"compiled body mismatch for {w['id']}")

        try:
            cmp = bp.compare(cbytes, target_bytes, w["relocations"])
        except ValueError as exc:
            raise AssertionError(f"byte_progress.compare rejected {w['id']}: {exc}") from exc
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise AssertionError(
                f"non-reloc byte diffs in {w['id']}: {cmp['non_relocation_difference_offsets'][:6]}"
            )
        if cmp["raw_equal_bytes"] != w["raw_equal_bytes"]:
            raise AssertionError(f"raw_equal_bytes mismatch for {w['id']}")

        tot_bytes += size
        tot_raw += cmp["raw_equal_bytes"]
        if cmp["raw_equal"]:
            raw_wins += 1
        cs = by_comp.setdefault(w["component"], {"windows": 0, "bytes": 0, "raw_equal_bytes": 0})
        cs["windows"] += 1
        cs["bytes"] += size
        cs["raw_equal_bytes"] += cmp["raw_equal_bytes"]

    sm = records["summary"]
    if (
        sm["windows"] != len(windows)
        or sm["total_bytes"] != tot_bytes
        or sm["raw_equal_bytes"] != tot_raw
        or sm["raw_equal_windows"] != raw_wins
        or sm["relocation_qualified_windows"] != len(windows)
        or sm["by_component"] != by_comp
    ):
        raise AssertionError("summary mismatch")


def run_negative_controls(
    records: dict,
    bodies: bytes,
    binary: bytes,
    fdes: dict[int, int],
    rela_map: dict[int, int],
) -> int:
    _exact_dict(records, "records")
    _exact_image_data(bodies, "bodies")
    _exact_image_data(binary, "binary")
    _exact_dict(fdes, "fdes")
    _exact_dict(rela_map, "rela_map")
    def mut_drop_reloc(r: dict, b: bytearray) -> None:
        # window 1 (chain_ext_config) has relocations; dropping one must fail
        r["windows"][1]["relocations"] = r["windows"][1]["relocations"][1:]

    def mut_flip_byte(r: dict, b: bytearray) -> None:
        b[0] ^= 0x01
        r["bodies_sha256"] = hashlib.sha256(bytes(b)).hexdigest()
        w0 = r["windows"][0]
        w0["compiled_sha256"] = hashlib.sha256(bytes(b[: w0["size"]])).hexdigest()

    def mut_bad_digest(r: dict, _b: bytearray) -> None:
        r["target_binary"]["sha256"] = "0" * 64

    def mut_bad_fde(r: dict, _b: bytearray) -> None:
        r["windows"][0]["end_va"] = f"0x{int(r['windows'][0]['end_va'], 16) + 1:x}"
        r["windows"][0]["size"] += 1

    def mut_overlap(r: dict, _b: bytearray) -> None:
        r["windows"].append(copy.deepcopy(r["windows"][0]))

    rejected = 0
    for name, fn in (
        ("drop_reloc", mut_drop_reloc),
        ("flip_byte", mut_flip_byte),
        ("bad_binary_digest", mut_bad_digest),
        ("bad_fde_bound", mut_bad_fde),
        ("internal_overlap", mut_overlap),
    ):
        mut_r = copy.deepcopy(records)
        mut_b = bytearray(bodies)
        fn(mut_r, mut_b)
        try:
            verify_records(mut_r, bytes(mut_b), binary, fdes, rela_map)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name!r} was NOT rejected")
    return rejected


def main() -> int:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true", help="Compile live and write records.json + bodies.bin")
    ap.add_argument("--rebuild", action="store_true", help="Compile live and assert exact match with records.json + bodies.bin")
    ap.add_argument("--self-test", action="store_true", help="Run negative controls in addition to full verification")
    args = ap.parse_args()

    binary = BINARY_PATH.read_bytes()
    fdes = load_fde_map()
    rela_map = load_rela_dyn_map(binary)

    if args.generate:
        rec, bodies = build_records_and_bodies(binary, fdes, rela_map)
        BODIES_PATH.write_bytes(bodies)
        RECORDS_PATH.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")

    records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    verify_records(records, bodies, binary, fdes, rela_map)

    if args.rebuild:
        rebuilt_rec, rebuilt_bodies = build_records_and_bodies(binary, fdes, rela_map)
        if rebuilt_bodies != bodies:
            raise AssertionError("live ThinLTO rebuild bodies.bin differs from committed bodies.bin")
        if rebuilt_rec["summary"] != records["summary"]:
            raise AssertionError("live ThinLTO rebuild summary differs from committed records.json")
        for rw, lw in zip(records["windows"], rebuilt_rec["windows"]):
            for key in ("id", "component", "start_va", "end_va", "size", "raw_equal_bytes", "relocations", "compiled_sha256", "target_sha256"):
                if rw[key] != lw[key]:
                    raise AssertionError(f"live rebuild mismatch in {rw['id']}.{key}")

    sm = records["summary"]
    bc = sm["by_component"]
    msg = (
        f"PASS: {sm['windows']}/{sm['windows']} relocation-qualified, "
        f"{sm['total_bytes']} B ({sm['raw_equal_bytes']} raw-equal, {sm['raw_equal_windows']} 100%-raw; "
        f"l1-shared {bc['l1-shared']['windows']}w/{bc['l1-shared']['bytes']}B, "
        f"action-wire {bc['action-wire']['windows']}w/{bc['action-wire']['bytes']}B; "
        f"rebuild={args.rebuild})"
    )
    if args.self_test:
        neg = run_negative_controls(records, bodies, binary, fdes, rela_map)
        msg += f", {neg}/{neg} negative controls rejected"
    print(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
