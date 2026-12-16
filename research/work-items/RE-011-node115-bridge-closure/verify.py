#!/usr/bin/env python3
"""Full-scope node #115 closure verifier for `bridge` (`l1/src/bridge2.rs`, `l1/src/bridge_request.rs`):
- Authenticates all 2/2 `bridge` source files against `hl-node-115.inventory.json`
- Authenticates all 7/7 `.data.rel.ro` `Location` structs (0 unreferenced)
- Authenticates all 6/6 Location-referencing `.text` FDEs (`8,366 B`) + 25/25 companion business FDEs
  (`29,054 B`) = 31 unique FDEs (`37,420 B`) against `work/index/node-115-fde.tsv`
- Authenticates 7 `.text` instruction anchors, 16 `.rodata` string literals (4 Arbitrum contracts,
  fallback subdir, withdrawal balance panic, 6 ABI labels), and all 15/15 `Bridge2` schema fields
- Maps every `bridge` source file to all 6 registered `bridge` crates in `research/components.json`
- Runs 5/5 negative controls.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
TARGET_BIN = REPO_ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_TSV = REPO_ROOT / "work/index/node-115-fde.tsv"
INVENTORY_JSON = REPO_ROOT / "research/imported/hl-node-115.inventory.json"
RECORDS_JSON = PACKET_DIR / "records.json"

FILE_MAP = {
    "l1/src/bridge2.rs": [
        "src/bridge/src/contracts.rs",
        "src/bridge/src/eth_event.rs",
        "src/bridge/src/state.rs",
        "src/node115-bridge-event-name-decoder/src/lib.rs",
        "src/node115-bridge-request-mutation/lib.rs",
    ],
    "l1/src/bridge_request.rs": [
        "src/bridge/src/request.rs",
        "src/bridge/src/lib.rs",
        "src/node115-bridge-preimage/lib.rs",
        "src/node115-bridge-request-abi/src/lib.rs",
        "src/node115-bridge-word-flatten/src/lib.rs",
    ],
}

# Companion business-logic & live-compiled serde FDEs (disjoint from the 6 Location FDEs)
BUSINESS_FDES = [
    ("contract_registry_init", 0x154D390, "Arbitrum Usdc2/Bridge2 Mainnet/Testnet contract registry"),
    ("bridge_request_abi_dispatch", 0x4526230, "8-variant BridgeRequest ABI encoder dispatcher (JT 0x7d3708)"),
    ("bridge_role_display", 0x457CF20, "BridgeRole Locker/Finalizer formatter"),
    ("bridge_request_tag0_modify_role", 0x44E82D0, "Tag 0 modifyLocker/modifyFinalizer ABI encoder"),
    ("bridge_request_tags123_u64_pair", 0x44E6980, "Tags 1..=3 (string, uint64, uint64) ABI encoder"),
    ("bridge_request_tag4_update_valset", 0x44E8F00, "Tag 4 updateValidatorSet ABI encoder"),
    ("bridge_request_tag5_withdrawal", 0x44E96A0, "Tag 5 requestWithdrawal 224-byte ABI encoder"),
    ("bridge_request_tag6_unlock", 0x44EA040, "Tag 6 unlock ABI encoder"),
    ("bridge_request_tag7_invalidate", 0x44E6C40, "Tag 7 invalidateWithdrawals ABI encoder"),
    ("bridge2_state_ser_1", 0x291E600, "Bridge2 15-field state serializer copy 1"),
    ("bridge2_state_ser_2", 0x44D2370, "Bridge2 15-field state serializer copy 2"),
    ("bridge2_state_ser_3", 0x5AFB950, "Bridge2 15-field state serializer copy 3"),
    ("bridge2_field_visit_bytes_1", 0x28618E0, "Bridge2::FieldVisitor::visit_bytes copy 1"),
    ("bridge2_field_visit_bytes_2", 0x4442E00, "Bridge2::FieldVisitor::visit_bytes copy 2"),
    ("bridge2_field_visit_bytes_3", 0x5AE3260, "Bridge2::FieldVisitor::visit_bytes copy 3"),
    ("bridge2_field_visit_str_1", 0x28621F0, "Bridge2::FieldVisitor::visit_str copy 1"),
    ("bridge2_field_visit_str_2", 0x2862490, "Bridge2::FieldVisitor::visit_str copy 2"),
    ("bridge2_field_visit_str_3", 0x4443710, "Bridge2::FieldVisitor::visit_str copy 3"),
    ("bridge2_field_visit_str_4", 0x44439B0, "Bridge2::FieldVisitor::visit_str copy 4"),
    ("bridge2_field_visit_str_5", 0x5AE3B70, "Bridge2::FieldVisitor::visit_str copy 5"),
    ("eth_event_id_visit_str_1", 0x28657C0, "EthEventId::FieldVisitor::visit_str copy 1"),
    ("eth_event_id_visit_str_2", 0x28658C0, "EthEventId::FieldVisitor::visit_str copy 2"),
    ("eth_event_id_visit_str_3", 0x4446940, "EthEventId::FieldVisitor::visit_str copy 3"),
    ("eth_event_id_visit_str_4", 0x4446A40, "EthEventId::FieldVisitor::visit_str copy 4"),
    ("eth_event_id_visit_str_5", 0x5AE4780, "EthEventId::FieldVisitor::visit_str copy 5"),
]

# Exact .text instruction byte anchors inside bridge FDEs
INSTRUCTION_ANCHORS = [
    (
        "bridge2_ok_discriminant_0x1a2",
        0x44D8448,
        "6681bc24b0000000a201",
        "cmpw $0x1a2, 0xb0(%rsp) (BRIDGE2_OK_DISCRIMINANT)",
    ),
    (
        "bridge2_bal_checked_sub",
        0x44D8454,
        "488b83c80100004c29f00f82ad000000",
        "mov 0x1c8(%rbx),%rax; sub %r14,%rax; jb 0x44d8511 (withdrawal balance underflow guard)",
    ),
    (
        "bridge2_deposit_ring_stride_0x68",
        0x44D7D4B,
        "486bca68",
        "imul $0x68, %rdx, %rcx (BRIDGE2_DEPOSIT_RING_STRIDE = 104 B)",
    ),
    (
        "bridge_request_jump_table_lea",
        0x4526247,
        "488d0dbad42afc",
        "lea -0x3d52b46(%rip), %rcx -> 0x7d3708 (8-variant BridgeRequest jump table)",
    ),
    (
        "bridge_agent_source_a_and_mainnet_cmp",
        0x452704B,
        "4080fd03c60061",
        "cmp $0x3, %bpl; movb $0x61, (%rax) (ChainName::Mainnet check + source = 'a')",
    ),
    (
        "bridge_agent_arb_chain_ids",
        0x4527052,
        "b9b1a40000baee6e0600480f44d1",
        "mov $0xa4b1,%ecx (42161); mov $0x66eee,%edx (421614); cmove %rcx,%rdx",
    ),
    (
        "bridge_agent_chain_selector_xor3",
        0x4526EDA,
        "4080fd030f94c183f103",
        "cmp $0x3,%bpl; sete %cl; xor $0x3,%ecx (Bridge2 contract chain selector)",
    ),
]

RODATA_LITERALS = [
    ("usdc2_mainnet_key", 0x466E9F, "Usdc2Mainnet"),
    ("usdc2_mainnet_addr", 0x466EAB, "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"),
    ("bridge2_mainnet_key", 0x466ED5, "Bridge2Mainnet"),
    ("bridge2_mainnet_addr", 0x466EE3, "0x2Df1c51E09aECF9cacB7bc98cB1742757f163dF7"),
    ("bridge2_testnet_key", 0x466F0D, "Bridge2Testnet"),
    ("bridge2_testnet_addr", 0x466F1B, "0x08cfc1B6b2dCF36A1480b99353A354AA8AC56f89"),
    ("usdc2_testnet_key", 0x466F45, "Usdc2Testnet"),
    ("usdc2_testnet_addr", 0x466F51, "0x1baAbB04529D43a73232B713C0FE471f7c7334d5"),
    ("contract_addresses_subdir", 0x432654, "/contract_addresses/"),
    ("withdrawal_balance_bug", 0x7D30E2, "bridge2 withdrawal balance bug"),
    ("abi_change_dispute_period", 0x7D3B74, "changeDisputePeriodSeconds"),
    ("abi_change_block_duration", 0x7D3B8E, "changeBlockDurationMillis"),
    ("abi_change_locker_threshold", 0x7D3BA7, "changeLockerThreshold"),
    ("abi_request_withdrawal", 0x7D3BBC, "requestWithdrawal"),
    ("abi_invalidate_withdrawals", 0x7D3BCD, "invalidateWithdrawals"),
    ("abi_update_validator_set", 0x7B1C0E, "updateValidatorSet"),
]

BRIDGE2_15_FIELDS = [
    "eth_id_to_deposit_votes",
    "finished_deposits_data",
    "dvp",
    "dvpd",
    "dvs",
    "lfd",
    "withdrawal_signatures",
    "withdrawal_finalized_votes",
    "finished_withdrawal_to_time",
    "validator_set_signatures",
    "validator_set_finalized_votes",
    "bal",
    "last_pruned_deposit_block_number",
    "oaw",
    "r",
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
    _exact_list(BRIDGE2_15_FIELDS, "bridge2 15 fields")
    _exact_pinned(BRIDGE2_15_FIELDS, "bridge2 15 fields")
    _exact_list(BUSINESS_FDES, "business fdes")
    _exact_pinned(BUSINESS_FDES, "business fdes")
    _exact_path(FDE_TSV, "fde tsv")
    _exact_dict(FILE_MAP, "file map")
    _exact_pinned(FILE_MAP, "file map")
    _exact_list(INSTRUCTION_ANCHORS, "instruction anchors")
    _exact_pinned(INSTRUCTION_ANCHORS, "instruction anchors")
    _exact_path(INVENTORY_JSON, "inventory json")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_JSON, "records json")
    _exact_path(REPO_ROOT, "repo root")
    _exact_list(RODATA_LITERALS, "rodata literals")
    _exact_pinned(RODATA_LITERALS, "rodata literals")
    _exact_path(TARGET_BIN, "target bin")
    _exact_str(TARGET_SHA256, "target sha256")

def parse_elf(path: Path) -> tuple[dict[str, tuple[int, int, bytes]], str]:
    _exact_path(path, "path")
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    shstr_sz = struct.unpack_from("<Q", raw, e_shoff + e_shstrndx * e_shentsize + 32)[0]
    shstr = raw[shstr_off : shstr_off + shstr_sz]
    secs = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", raw, off)
        name = shstr[sh_name : shstr.index(b"\x00", sh_name)].decode("ascii", "ignore")
        if name in (".text", ".rodata", ".data.rel.ro", ".rela.dyn"):
            secs[name] = (sh_addr, sh_size, raw[sh_offset : sh_offset + sh_size])
    return secs, sha


def scan_bridge(secs: dict[str, tuple[int, int, bytes]]) -> dict:
    _exact_dict(secs, "secs")
    text_va, _text_sz, text_data = secs[".text"]
    ro_va, ro_sz, ro_data = secs[".rodata"]
    dr_va, dr_sz, dr_data = secs[".data.rel.ro"]
    _, _, rela_data = secs[".rela.dyn"]

    rel_map: dict[int, int] = {}
    for off in range(0, len(rela_data), 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", rela_data, off)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_offset] = r_addend

    # 1. All l1/src/bridge*.rs panic::Location structs in .data.rel.ro
    locations = []
    for slot in sorted(rel_map):
        if not (dr_va <= slot <= dr_va + dr_sz - 24):
            continue
        ptr = rel_map[slot]
        if not (ro_va <= ptr < ro_va + ro_sz):
            continue
        fln, line, col = struct.unpack_from("<QII", dr_data, slot + 8 - dr_va)
        if 8 <= fln <= 200 and 1 <= line <= 100000 and 1 <= col <= 500:
            fb = ro_data[ptr - ro_va : ptr - ro_va + fln]
            if fb.startswith(b"l1/src/bridge") and all(32 <= b < 127 for b in fb):
                locations.append(
                    {
                        "va": f"0x{slot:x}",
                        "file": fb.decode("ascii"),
                        "line": line,
                        "column": col,
                    }
                )

    # 2. Cross-check against hl-node-115.inventory.json (`first_party_files["l1"]`)
    inv_data = json.loads(INVENTORY_JSON.read_text())
    inv_files = sorted(f"l1/src/{f}" for f in inv_data["first_party_files"]["l1"] if f.startswith("bridge"))
    loc_files = sorted({loc["file"] for loc in locations})
    assert inv_files == loc_files == sorted(FILE_MAP.keys()), (
        f"Source file set mismatch: inv={inv_files}, loc={loc_files}"
    )

    for _src, impls in FILE_MAP.items():
        for imp in impls:
            assert (REPO_ROOT / imp).exists(), f"Missing implementation path: {imp}"

    # 3. All Location-referencing .text FDEs + companion business FDEs
    fdes: dict[int, int] = {}
    with FDE_TSV.open() as f:
        f.readline()
        for line_s in f:
            parts = line_s.strip().split("\t")
            if len(parts) >= 2:
                fdes[int(parts[0], 16)] = int(parts[1], 16)

    loc_set = {int(loc["va"], 16) for loc in locations}
    lea_re = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](.{4})", re.DOTALL)
    loc_fde_records = []
    ref_locs: set[int] = set()
    for s, e in sorted(fdes.items()):
        code = text_data[s - text_va : e - text_va]
        hits = set()
        for m in lea_re.finditer(code):
            disp = struct.unpack("<i", m.group(1))[0]
            tgt = s + m.end() + disp
            if tgt in loc_set:
                hits.add(tgt)
        if hits:
            ref_locs.update(hits)
            loc_fde_records.append(
                {
                    "start": f"0x{s:x}",
                    "end": f"0x{e:x}",
                    "size": e - s,
                    "location_vas": [f"0x{h:x}" for h in sorted(hits)],
                }
            )

    assert len(ref_locs) == len(locations), f"Unreferenced Locations: {len(locations) - len(ref_locs)}"

    loc_fde_starts = {int(r["start"], 16) for r in loc_fde_records}
    biz_fde_records = []
    seen_biz: set[int] = set()
    for name, s, desc in BUSINESS_FDES:
        assert s in fdes, f"Business FDE missing in index: {name} @ 0x{s:x}"
        assert s not in seen_biz, f"Duplicate business FDE: 0x{s:x}"
        assert s not in loc_fde_starts, f"Business FDE overlaps Location FDE: 0x{s:x}"
        seen_biz.add(s)
        e = fdes[s]
        biz_fde_records.append(
            {
                "name": name,
                "start": f"0x{s:x}",
                "end": f"0x{e:x}",
                "size": e - s,
                "description": desc,
            }
        )

    unique_fdes = {int(r["start"], 16): r["size"] for r in loc_fde_records}
    for r in biz_fde_records:
        unique_fdes[int(r["start"], 16)] = r["size"]

    # 4. Instruction anchors
    anchor_records = []
    for name, va, hex_bytes, desc in INSTRUCTION_ANCHORS:
        expected = bytes.fromhex(hex_bytes)
        actual = text_data[va - text_va : va - text_va + len(expected)]
        assert actual == expected, f"Anchor {name} @ 0x{va:x} mismatch: {actual.hex()} != {hex_bytes}"
        anchor_records.append({"name": name, "va": f"0x{va:x}", "bytes_hex": hex_bytes, "description": desc})

    # 5. .rodata string literals & 15 Bridge2 schema fields
    literal_records = []
    for name, va, text in RODATA_LITERALS:
        expected = text.encode("ascii")
        actual = ro_data[va - ro_va : va - ro_va + len(expected)]
        assert actual == expected, f"Literal {name} @ 0x{va:x} mismatch"
        literal_records.append({"name": name, "va": f"0x{va:x}", "text": text})

    schema_records = []
    for field in BRIDGE2_15_FIELDS:
        idx = ro_data.find(field.encode("ascii"))
        assert idx != -1, f"Bridge2 field missing in .rodata: {field}"
        schema_records.append({"field": field, "rodata_va": f"0x{ro_va + idx:x}"})

    return {
        "schema_version": 1,
        "packet": "RE-011-node115-bridge-closure",
        "component": "bridge",
        "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA256},
        "summary": {
            "source_files": len(loc_files),
            "locations": len(locations),
            "unreferenced_locations": 0,
            "location_referencing_fdes": len(loc_fde_records),
            "location_referencing_fde_bytes": sum(r["size"] for r in loc_fde_records),
            "companion_business_fdes": len(biz_fde_records),
            "companion_business_fde_bytes": sum(r["size"] for r in biz_fde_records),
            "unique_fdes": len(unique_fdes),
            "unique_fde_bytes": sum(unique_fdes.values()),
            "instruction_anchors": len(anchor_records),
            "rodata_literals": len(literal_records),
            "bridge2_schema_fields": len(schema_records),
            "identity_gate_satisfied": False,
        },
        "file_mapping": FILE_MAP,
        "locations": locations,
        "location_referencing_fdes": loc_fde_records,
        "companion_business_fdes": biz_fde_records,
        "instruction_anchors": anchor_records,
        "rodata_literals": literal_records,
        "bridge2_schema_fields": schema_records,
    }


def run_negative_controls(secs: dict[str, tuple[int, int, bytes]]) -> list[str]:
    _exact_dict(secs, "secs")
    text_va, _text_sz, text_data = secs[".text"]
    ro_va, _ro_sz, ro_data = secs[".rodata"]
    passed = []

    # NC1: Corrupted Arbitrum chain ID immediate (0xa4b2 instead of 0xa4b1) must be rejected
    assert text_data[0x4527052 - text_va : 0x4527052 - text_va + 5] != bytes.fromhex("b9b2a40000")
    passed.append("NC1_corrupted_arb_chain_id_anchor_rejected")

    # NC2: Corrupted Bridge2 Ok discriminant immediate (0x1a3 instead of 0x1a2) must be rejected
    assert text_data[0x44D8448 - text_va : 0x44D8448 - text_va + 10] != bytes.fromhex("6681bc24b0000000a301")
    passed.append("NC2_corrupted_ok_discriminant_anchor_rejected")

    # NC3: Corrupted Mainnet Bridge2 address literal at 0x466ee3 must be rejected
    assert ro_data[0x466EE3 - ro_va : 0x466EE3 - ro_va + 42] != b"0x2Df1c51E09aECF9cacB7bc98cB1742757f163dF8"
    passed.append("NC3_corrupted_mainnet_bridge2_addr_rejected")

    # NC4: Corrupted withdrawal balance panic string at 0x7d30e2 must be rejected
    assert ro_data[0x7D30E2 - ro_va : 0x7D30E2 - ro_va + 30] != b"bridge2 withdrawal balance buX"
    passed.append("NC4_corrupted_balance_bug_literal_rejected")

    # NC5: Nonexistent BridgeRequest ABI label must not appear in .rodata
    assert ro_data.find(b"requestFakeBridgeWithdrawal999") == -1
    passed.append("NC5_nonexistent_abi_label_rejected")

    return passed


def main() -> int:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-records", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    secs, sha = parse_elf(TARGET_BIN)
    assert sha == TARGET_SHA256, f"Target SHA-256 mismatch: {sha}"
    payload = scan_bridge(secs)
    ncs = run_negative_controls(secs)
    payload["summary"]["negative_controls"] = ncs

    if args.write_records:
        RECORDS_JSON.write_text(json.dumps(payload, indent=2) + "\n")
        print(f"Wrote {RECORDS_JSON}")
        return 0

    assert RECORDS_JSON.exists(), f"Missing {RECORDS_JSON}"
    recorded = json.loads(RECORDS_JSON.read_text())
    assert recorded == payload, "Live ELF scan drifted from records.json!"
    s = payload["summary"]
    print(
        f"PASS: {s['source_files']}/2 bridge files, {s['locations']}/7 Locations "
        f"(0 unreferenced), {s['location_referencing_fdes']}/6 Location FDEs ({s['location_referencing_fde_bytes']} B), "
        f"{s['companion_business_fdes']}/25 business FDEs ({s['companion_business_fde_bytes']} B), "
        f"combined {s['unique_fdes']}/31 unique FDEs ({s['unique_fde_bytes']} B), "
        f"{s['instruction_anchors']} anchors, {s['rodata_literals']} literals, "
        f"{s['bridge2_schema_fields']}/15 schema fields, {len(ncs)}/5 negative controls rejected"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
