#!/usr/bin/env python3
"""Verify the bounded node #115 consensus round-progression static packet.

Authenticates the pinned Linux x86-64 node #115 ELF, checks FDE boundaries and
full body SHA-256 digests for the five functions in scope, pins key instruction
sequences, relocation slots, and read-only literals via Capstone 5.0.7 decoded
from FDE starts, and executes in-memory corruption/negative controls.

No target code is executed.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Five FDE-bounded functions in node #115 covering jailed-validator history lookup,
# TC high-QC selection, timeout quorum + 1/3 amplification, local timeout broadcast,
# and round advancement.
SCOPED_FUNCTIONS = [
    ("jailed_validators_for_round", 0x595c3a0, 0x595c5f3),
    ("tc_from_timeouts", 0x5960010, 0x5960381),
    ("check_timeout_quorum_and_advance", 0x2e112f0, 0x2e11afb),
    ("broadcast_local_timeout", 0x2e154e0, 0x2e157b2),
    ("advance_round", 0x2e19920, 0x2e1a118),
]

# Selected instruction windows anchored inside those five FDEs (each verified
# against FDE-start Capstone decoding so interior bytes cannot masquerade as
# instruction starts).
SCOPED_WINDOWS = [
    # 0x595c3a0: jailed_validators_for_round warning threshold + query round math + outputs
    ("jailed_warn_threshold", 0x595c3a0, 0x595c3b5, 0x595c431),
    ("jailed_query_round", 0x595c3a0, 0x595c53c, 0x595c584),
    ("jailed_output_tags", 0x595c3a0, 0x595c5ca, 0x595c5e5),
    # 0x5960010: tc_from_timeouts empty None niche + last-wins max high_qc.round loop
    ("tc_empty_niche", 0x5960010, 0x5960027, 0x5960072),
    ("tc_max_high_qc_loop", 0x5960010, 0x59600d0, 0x596012e),
    ("tc_round_store", 0x5960010, 0x59602f0, 0x5960312),
    # 0x2e112f0: check_timeout_quorum_and_advance 1/3 amplification + quorum -> TC -> advance
    ("timeout_amplify_and_quorum", 0x2e112f0, 0x2e11896, 0x2e11902),
    ("timeout_amplify_overflow", 0x2e112f0, 0x2e11ac8, 0x2e11add),
    ("timeout_tc_and_advance", 0x2e112f0, 0x2e119bd, 0x2e11a2f),
    # 0x2e154e0: broadcast_local_timeout flag write + tag 2 / conditional tag 3 queue pushes
    ("local_timeout_queue_tags", 0x2e154e0, 0x2e15687, 0x2e1571c),
    # 0x2e19920: advance_round stale check, saturating +1, metric 6/7/8, state reset, leader timer
    ("advance_round_guard", 0x2e19920, 0x2e19937, 0x2e1997c),
    ("advance_round_metric_tag", 0x2e19920, 0x2e19b67, 0x2e19b9a),
    ("advance_round_state_reset", 0x2e19920, 0x2e19dad, 0x2e19dfa),
    ("advance_round_proposer_cmp", 0x2e19920, 0x2e19e6b, 0x2e19edc),
    ("advance_round_ret_setae", 0x2e19920, 0x2e19fdd, 0x2e19fe3),
]

SCOPED_FACTS = [
    # Relocation slots (R_X86_64_RELATIVE = 8)
    {"kind": "relocation", "address": "0x64e64b0", "target": "0x595e5c0", "label": "slot_stakes_for_round"},
    {"kind": "relocation", "address": "0x64e8780", "target": "0x595bc40", "label": "slot_consensus_quorum"},
    {"kind": "relocation", "address": "0x64e8788", "target": "0x5960010", "label": "slot_tc_from_timeouts"},
    {"kind": "relocation", "address": "0x64e86f0", "target": "0x595cb30", "label": "slot_proposer_selection"},
    {"kind": "relocation", "address": "0x64e0b18", "target": "0x150b310", "label": "slot_high_round_warn_log"},
    {"kind": "relocation", "address": "0x64e5b78", "target": "0x57e7100", "label": "slot_round_metric_record"},
    {"kind": "relocation", "address": "0x64e0840", "target": "0x5cf1fc0", "label": "slot_timer_reset"},
    {"kind": "relocation", "address": "0x64e86d8", "target": "0x59631f0", "label": "slot_outbound_queue_grow"},
    # Read-only literals
    {"kind": "literal", "address": "0x9383de", "ascii": "jailed validators", "label": "rodata_jailed_validators"},
    {"kind": "literal", "address": "0x43d23c", "ascii": "\tQuerying \xc0% for high round, is execution behind?", "label": "rodata_high_round_warn"},
    # Key RIP-relative calls and direct calls
    {"kind": "rip", "address": "0x595c3b5", "mnemonic": "lea", "target": "0x9383de", "register": "rax", "label": "jailed_label_lea"},
    {"kind": "direct", "address": "0x595c57f", "mnemonic": "call", "target": "0x4dce7b0", "label": "jailed_history_range_call"},
    {"kind": "direct", "address": "0x595c5c0", "mnemonic": "call", "target": "0x51f5470", "label": "jailed_history_btree_last_call"},
    {"kind": "rip", "address": "0x2e115e1", "mnemonic": "call", "target": "0x64e64b0", "label": "timeout_stakes_slot_call"},
    {"kind": "direct", "address": "0x2e117c0", "mnemonic": "call", "target": "0x4e44c00", "label": "timeout_signed_stake_sum_call"},
    {"kind": "direct", "address": "0x2e1188e", "mnemonic": "call", "target": "0x4e406f0", "label": "timeout_total_stake_sum_call"},
    {"kind": "rip", "address": "0x2e118bc", "mnemonic": "call", "target": "0x64e8780", "label": "timeout_quorum_slot_call"},
    {"kind": "direct", "address": "0x2e118ed", "mnemonic": "call", "target": "0x2e154e0", "label": "timeout_amplify_local_call"},
    {"kind": "rip", "address": "0x2e119d9", "mnemonic": "call", "target": "0x64e8788", "label": "timeout_tc_build_slot_call"},
    {"kind": "direct", "address": "0x2e11a1b", "mnemonic": "call", "target": "0x2e19920", "label": "timeout_advance_round_call"},
    {"kind": "direct", "address": "0x2e11a27", "mnemonic": "call", "target": "0x2e13ea0", "label": "timeout_try_propose_call"},
    {"kind": "rip", "address": "0x2e199ac", "mnemonic": "call", "target": "0x64e86f0", "label": "advance_cur_proposer_call"},
    {"kind": "rip", "address": "0x2e19e85", "mnemonic": "call", "target": "0x64e86f0", "label": "advance_next_proposer_call"},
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
    _exact_path(HERE, "here")
    _exact_str(PIN, "pin")
    _exact_path(ROOT, "root")
    _exact_list(SCOPED_FACTS, "scoped facts")
    _exact_pinned(SCOPED_FACTS, "scoped facts")
    _exact_list(SCOPED_FUNCTIONS, "scoped functions")
    _exact_pinned(SCOPED_FUNCTIONS, "scoped functions")
    _exact_list(SCOPED_WINDOWS, "scoped windows")
    _exact_pinned(SCOPED_WINDOWS, "scoped windows")
    _exact_int(X86_OP_IMM, "x86 op imm", 1 << 512, -(1 << 512))
    _exact_int(X86_OP_MEM, "x86 op mem", 1 << 512, -(1 << 512))
    _exact_int(X86_REG_RIP, "x86 reg rip", 1 << 512, -(1 << 512))

def require(condition: bool, label: str) -> None:
    _exact_bool(condition, "condition")
    _exact_str(label, "label")
    if not condition:
        raise ValueError(label)


def load_elf_support():
    helper_path = ROOT / "research/work-items/RE-001-node115-registry-row-labels/verify.py"
    spec = importlib.util.spec_from_file_location("node115_elf_support", helper_path)
    helper = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(helper)
    return helper


class Overlay:
    def __init__(self, image, address: int, replacement: bytes):
        _exact_obj(image, "image")
        _exact_int(address, "address", 1 << 512, -(1 << 512))
        _exact_image_data(replacement, "replacement")
        self.image = image
        self.address = address
        self.replacement = replacement
        self.sections = image.sections

    def get(self, address: int, size: int) -> bytes:
        _exact_int(address, "address", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        result = bytearray(self.image.get(address, size))
        for i, value in enumerate(self.replacement):
            relative = self.address + i - address
            if 0 <= relative < size:
                result[relative] = value
        return bytes(result)


def generate_records(target: Path) -> dict:
    _exact_path(target, "target")
    data = target.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN, "target SHA-256")
    require(capstone.__version__ == "5.0.7", "Capstone 5.0.7 required")
    helper = load_elf_support()
    image = helper.Image(data)
    _, fdes = helper.eh_frame_records(data, image.sections)
    fde_by_start = {f["start"]: f for f in fdes}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    functions = []
    decoded_cache = {}
    for name, start, end in SCOPED_FUNCTIONS:
        f = fde_by_start[start]
        require(f["end"] == end, f"FDE end mismatch for {name}")
        raw = image.get(start, end - start)
        rows = list(decoder.disasm(raw, start))
        decoded_cache[start] = rows
        functions.append(
            {
                "name": name,
                "start": hex(start),
                "end": hex(end),
                "size": end - start,
                "instruction_count": len(rows),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        )

    windows = []
    for label, fde_start, w_start, w_end in SCOPED_WINDOWS:
        f = fde_by_start[fde_start]
        rows = [r for r in decoded_cache[fde_start] if w_start <= r.address < w_end]
        require(rows and rows[0].address == w_start and rows[-1].address + rows[-1].size == w_end, f"window align {label}")
        raw = image.get(w_start, w_end - w_start)
        windows.append(
            {
                "label": label,
                "fde": [hex(f["start"]), hex(f["end"])],
                "start": hex(w_start),
                "end": hex(w_end),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "rows": [[hex(r.address), r.bytes.hex(), f"{r.mnemonic} {r.op_str}".strip()] for r in rows],
            }
        )

    return {
        "schema_version": 1,
        "work_item": "RE-008-node115-round-progression",
        "component": "consensus",
        "target_path": "artifacts/node/115/hl-node",
        "target_sha256": PIN,
        "capstone_version": capstone.__version__,
        "functions": functions,
        "windows": windows,
        "facts": SCOPED_FACTS,
    }


def check_facts(image, relocations, packet, decoder) -> None:
    _exact_obj(image, "image")
    _exact_dict(relocations, "relocations")
    _exact_dict(packet, "packet")
    _exact_obj(decoder, "decoder")
    for fact in packet["facts"]:
        address = int(fact["address"], 16)
        kind = fact["kind"]
        if kind == "literal":
            expected = fact["ascii"].encode("latin-1")
            require(image.get(address, len(expected)) == expected, fact["label"])
            continue
        if kind == "relocation":
            observed = relocations.get(address)
            require(
                observed is not None and observed[0] == 8 and observed[1] == int(fact["target"], 16),
                fact["label"],
            )
            continue
        rows = list(decoder.disasm(image.get(address, 15), address, count=1))
        require(len(rows) == 1, fact["label"])
        row = rows[0]
        if kind == "direct":
            require(
                row.mnemonic == fact["mnemonic"]
                and len(row.operands) == 1
                and row.operands[0].type == X86_OP_IMM
                and row.operands[0].imm == int(fact["target"], 16),
                fact["label"],
            )
        elif kind == "rip":
            operands = [o for o in row.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP]
            require(
                row.mnemonic == fact["mnemonic"]
                and len(operands) == 1
                and row.address + row.size + operands[0].mem.disp == int(fact["target"], 16),
                fact["label"],
            )
            if "register" in fact:
                require(row.reg_name(row.operands[0].reg) == fact["register"], fact["label"])
        else:
            raise ValueError(f"unknown fact kind: {kind}")


def verify_packet(target: Path, packet: dict) -> dict:
    _exact_path(target, "target")
    _exact_dict(packet, "packet")
    _exact_tables()
    data = target.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PIN == packet["target_sha256"], "target SHA-256")
    require(capstone.__version__ == packet["capstone_version"], "Capstone version match")
    helper = load_elf_support()
    image = helper.Image(data)
    relocations = image.relocs()
    _, fdes = helper.eh_frame_records(data, image.sections)
    fde_by_start = {f["start"]: f for f in fdes}
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    decoded_cache = {}
    total_fn_bytes = 0
    for fn in packet["functions"]:
        start, end = int(fn["start"], 16), int(fn["end"], 16)
        f = fde_by_start.get(start)
        require(f is not None and f["end"] == end, f"FDE match {fn['name']}")
        raw = image.get(start, end - start)
        require(hashlib.sha256(raw).hexdigest() == fn["sha256"], f"function SHA-256 {fn['name']}")
        rows = list(decoder.disasm(raw, start))
        require(len(rows) == fn["instruction_count"], f"instruction count {fn['name']}")
        decoded_cache[start] = rows
        total_fn_bytes += len(raw)

    window_bytes = 0
    window_rows = 0
    for window in packet["windows"]:
        start, end = int(window["start"], 16), int(window["end"], 16)
        fde_start, fde_end = int(window["fde"][0], 16), int(window["fde"][1], 16)
        f = fde_by_start.get(fde_start)
        require(f is not None and f["end"] == fde_end and fde_start <= start and end <= fde_end, f"enclosing FDE {window['label']}")
        rows = [r for r in decoded_cache[fde_start] if start <= r.address < end]
        require(rows and rows[0].address == start and rows[-1].address + rows[-1].size == end, f"window bounds {window['label']}")
        raw = image.get(start, end - start)
        require(hashlib.sha256(raw).hexdigest() == window["sha256"], f"window SHA-256 {window['label']}")
        actual = [[hex(r.address), r.bytes.hex(), f"{r.mnemonic} {r.op_str}".strip()] for r in rows]
        require(actual == window["rows"], f"window rows {window['label']}")
        window_bytes += len(raw)
        window_rows += len(rows)

    check_facts(image, relocations, packet, decoder)

    # Corruption / negative controls: each damage must be caught.
    negative_controls = [
        ("flip_jailed_literal", Overlay(image, 0x9383de, b"X"), relocations),
        ("flip_amplify_mul_imm", Overlay(image, 0x2e118d0, b"\x04"), relocations),
        ("flip_advance_round_setae", Overlay(image, 0x2e19fe0, b"\x0f\x92\xc0"), relocations),
        ("flip_tc_empty_niche_inc", Overlay(image, 0x5960064, b"\x49\xff\xce"), relocations),
        ("wrong_slot_reloc", image, {**relocations, 0x64e8788: (8, 0x5960011)}),
        ("corrupt_timeout_amplify_call", Overlay(image, 0x2e118ed, b"\xe8\x00\x00\x00\x00"), relocations),
    ]
    caught = []
    for ctrl_name, ctrl_img, ctrl_relocs in negative_controls:
        failed = False
        try:
            # Check windows + facts against corrupted image/relocs
            for window in packet["windows"]:
                start, end = int(window["start"], 16), int(window["end"], 16)
                raw = ctrl_img.get(start, end - start)
                require(hashlib.sha256(raw).hexdigest() == window["sha256"], window["label"])
            check_facts(ctrl_img, ctrl_relocs, packet, decoder)
        except ValueError as exc:
            failed = True
            caught.append({"control": ctrl_name, "rejected_by": str(exc)})
        require(failed, f"negative control not caught: {ctrl_name}")

    return {
        "target_sha256": PIN,
        "functions_verified": len(packet["functions"]),
        "total_function_bytes": total_fn_bytes,
        "windows_verified": len(packet["windows"]),
        "window_bytes": window_bytes,
        "window_rows": window_rows,
        "facts_verified": len(packet["facts"]),
        "negative_controls_passed": len(caught),
        "negative_controls": caught,
    }


def main() -> None:
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    parser.add_argument("--generate", action="store_true", help="Write records.json from the pinned target")
    args = parser.parse_args()
    records_path = HERE / "records.json"
    if args.generate:
        rec = generate_records(args.target)
        records_path.write_text(json.dumps(rec, indent=2) + "\n")
    packet = json.loads(records_path.read_text())
    report = verify_packet(args.target, packet)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
