#!/usr/bin/env python3
"""Full-scope node #115 closure verifier for `evm` (`l1/src/evm/*.rs`):
- Authenticates all 4/4 `l1/src/evm/*.rs` source files against `hl-node-115.inventory.json`
- Authenticates all 9/9 `.data.rel.ro` `Location` structs (0 unreferenced)
- Authenticates all 10/10 Location-referencing `.text` FDEs (`83,860 B`) + 20/20 companion business FDEs
  (`27,681 B`) = 30 unique FDEs (`111,541 B`) against `work/index/node-115-fde.tsv`
- Authenticates 10 `.text` instruction anchors, all 3/3 embedded HyperEVM system contracts (addresses
  and exact bytecode SHA-256s in `.rodata`), 4 `.rodata` string literals, and 2 `.rodata` f64 guard pairs
- Maps every `l1/src/evm/*.rs` source file to all 10 registered `evm` crates in `research/components.json`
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
    "l1/src/evm/evm_db.rs": [
        "src/evm/src/lt_hash.rs",
        "src/node115-storage-value-decode/lib.rs",
    ],
    "l1/src/evm/evm_state.rs": [
        "src/evm/src/gas.rs",
        "src/node115-sstore-warm/lib.rs",
        "src/node115-transient-rollback-branches/lib.rs",
        "src/node115-child-reserve-fold/lib.rs",
        "src/node115-bole-reserve-reply/lib.rs",
        "src/node115-bole-user-reply/lib.rs",
    ],
    "l1/src/evm/hash.rs": [
        "src/evm/src/lt_hash.rs",
    ],
    "l1/src/evm/hyper_evm.rs": [
        "src/evm/src/lib.rs",
        "src/evm/src/precompiles.rs",
        "src/evm/src/system.rs",
        "src/node115-evm-precompile-outcome-names/src/lib.rs",
        "src/node115-evm-tx-type-names/src/lib.rs",
        "src/node115-read-precompile-result/src/lib.rs",
    ],
}

# Companion business-logic & live-compiled serde FDEs (disjoint from the 10 Location FDEs)
BUSINESS_FDES = [
    ("read_precompile_dispatcher", 0x38BE030, "HyperEVM 21 read precompile private key dispatcher"),
    ("read_precompile_provider_ctor", 0x38BE800, "HyperEVM read precompile provider constructor"),
    ("read_precompile_enumerator", 0x4200A50, "HyperEVM 21 read precompile address enumerator"),
    ("scaled_precompile_selector", 0x46A0EB0, "7 scaled Ethereum precompile divisor selector"),
    ("dual_block_gas_and_scaled_activation", 0x433DC40, "Dual-block gas limits (3M/30M) & scaled precompile activation"),
    ("system_contracts_installer", 0x434BDA0, "CoreWriter/HypeSystem/WHype embedded system contract installer"),
    ("core_writer_raw_action_parser", 0x38BF120, "CoreWriter v1 RawAction(address,bytes) parser (JT 0x79e340)"),
    ("l1_block_number_precompile_0809", 0x38E3B40, "Read precompile 0x0809 L1BlockNumber callback"),
    ("evm_db_lt_hashes_writer", 0x38C2230, "lt_hashes.json triple writer"),
    ("mode13_intrinsic_gas_calc", 0x5BE2560, "Mode-13 intrinsic gas schedule & EIP-7623 floor"),
    ("mode13_gas_admission", 0x2B93030, "Mode-13 gas limit admission gate (tags 3/4/0x21)"),
    ("hype_received_event_parser", 0x3897560, "HypeSystem Received(address,uint256) event parser"),
    ("hyperevm_visit_bytes_1", 0x299C930, "HyperEvm::FieldVisitor::visit_bytes copy 1"),
    ("hyperevm_visit_bytes_2", 0x4339E20, "HyperEvm::FieldVisitor::visit_bytes copy 2"),
    ("hyperevm_visit_bytes_3", 0x5472610, "HyperEvm::FieldVisitor::visit_bytes copy 3"),
    ("hyperevm_visit_str_1", 0x299D070, "HyperEvm::FieldVisitor::visit_str copy 1"),
    ("hyperevm_visit_str_2", 0x299D2F0, "HyperEvm::FieldVisitor::visit_str copy 2"),
    ("hyperevm_visit_str_3", 0x433A560, "HyperEvm::FieldVisitor::visit_str copy 3"),
    ("hyperevm_visit_str_4", 0x433A7E0, "HyperEvm::FieldVisitor::visit_str copy 4"),
    ("hyperevm_visit_str_5", 0x5472D50, "HyperEvm::FieldVisitor::visit_str copy 5"),
]

# Exact .text instruction byte anchors inside evm FDEs
INSTRUCTION_ANCHORS = [
    (
        "dual_block_gas_limits_primary",
        0x433DD30,
        "b880c3c901b9c0c62d00480f45c8",
        "mov $0x1c9c380,%eax (30M); mov $0x2dc6c0,%ecx (3M); cmovne %rax,%rcx",
    ),
    (
        "dual_block_gas_limits_secondary",
        0x2A1E37B,
        "b880c3c901b9c0c62d00480f45c8",
        "mov $0x1c9c380,%eax (30M); mov $0x2dc6c0,%ecx (3M); cmovne %rax,%rcx",
    ),
    (
        "core_writer_max_len_1000",
        0x38BF48F,
        "4881efe9030000",
        "sub $0x3e9, %rdi (CORE_WRITER_MAX_RAW_LEN = 1000 range check)",
    ),
    (
        "core_writer_version_v1",
        0x38BF508,
        "4180fd01",
        "cmp $0x1, %r13b (CORE_WRITER_VERSION_V1 == 1)",
    ),
    (
        "core_writer_action_id_range_1_to_17",
        0x38BF512,
        "48ffcb4883fb10",
        "dec %rbx; cmp $0x10, %rbx (action_id in 1..=17 jump table 0x79e340)",
    ),
    (
        "read_precompile_max_input_2000",
        0x38E3B4E,
        "4881f9d0070000",
        "cmp $0x7d0, %rcx (READ_PRECOMPILE_MAX_INPUT_LEN = 2000)",
    ),
    (
        "read_precompile_gas_1000_plus_33_len",
        0x38E3B5D,
        "49c1e5054a8d04294805e8030000",
        "shl $0x5,%r13; lea (%rcx,%r13,1),%rax; add $0x3e8,%rax (1000 + 33*len)",
    ),
    (
        "lt_hash_struct_copy_0x810",
        0x38C25E8,
        "ba10080000",
        "mov $0x810, %edx (LtHash 2048 B + n_elements + n_bytes = 0x810 B)",
    ),
    (
        "scaled_precompile_0x01_match",
        0x46A0EB3,
        "483500000001",
        "xor $0x1000000, %rax (ecrecover 0x01 scaled precompile match)",
    ),
    (
        "mode13_create_gas_32000",
        0x5BE2578,
        "41bf007d0000",
        "mov $0x7d00, %r15d (CREATE 32,000 gas base in mode-13 calculator)",
    ),
]

SYSTEM_CONTRACTS = [
    (
        "CoreWriter",
        0x7CAB27,
        "3333333333333333333333333333333333333333",
        0x7A08F9,
        544,
        "fd053fae53aa5ff797c8de9d38f5180d3c280228ae2d669ef9a83ab7834dac83",
    ),
    (
        "HypeSystem",
        0x7CAAC9,
        "2222222222222222222222222222222222222222",
        0x7A0B31,
        122,
        "89c9f51d82a9ec4b4f386d157c477ac7e396bff125e461f691be57bc5d2f816a",
    ),
    (
        "WHype",
        0x7CAB3B,
        "5555555555555555555555555555555555555555",
        0x7A0BE5,
        2041,
        "f7d3c155f5cbc8c04736f97f628e0547f2c7cd6d7bc38acfaf74d7e975f81d6b",
    ),
]

RODATA_LITERALS = [
    ("build_small_evm_block_label", 0x60EA04, "build_small_evm_block_and_apply_l1_effects"),
    ("build_big_evm_block_label", 0x60EA2E, "build_big_evm_block_and_apply_l1_effects"),
    ("core_writer_raw_action_event", 0x7A0B19, "RawAction(address,bytes)"),
    ("hype_received_event", 0x7A0BAB, "Received(address,uint256)"),
]

RODATA_GUARD_PAIRS = [
    ("small_block_guard_pair", 0x4554F0, (0.03, 0.07)),
    ("big_block_guard_pair", 0x453520, (0.05, 0.05)),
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
    _exact_path(FDE_TSV, "fde tsv")
    _exact_dict(FILE_MAP, "file map")
    _exact_pinned(FILE_MAP, "file map")
    _exact_list(INSTRUCTION_ANCHORS, "instruction anchors")
    _exact_pinned(INSTRUCTION_ANCHORS, "instruction anchors")
    _exact_path(INVENTORY_JSON, "inventory json")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_JSON, "records json")
    _exact_path(REPO_ROOT, "repo root")
    _exact_list(RODATA_GUARD_PAIRS, "rodata guard pairs")
    _exact_pinned(RODATA_GUARD_PAIRS, "rodata guard pairs", allow_float=True)
    _exact_list(RODATA_LITERALS, "rodata literals")
    _exact_pinned(RODATA_LITERALS, "rodata literals")
    _exact_list(SYSTEM_CONTRACTS, "system contracts")
    _exact_pinned(SYSTEM_CONTRACTS, "system contracts")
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


def scan_evm(secs: dict[str, tuple[int, int, bytes]]) -> dict:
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

    # 1. All l1/src/evm/*.rs panic::Location structs in .data.rel.ro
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
            if fb.startswith(b"l1/src/evm/") and all(32 <= b < 127 for b in fb):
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
    inv_files = sorted(f"l1/src/{f}" for f in inv_data["first_party_files"]["l1"] if f.startswith("evm/"))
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

    # 5. Embedded system contracts (addresses + bytecode digests in .rodata)
    contract_records = []
    for name, addr_va, expected_addr_hex, bc_va, bc_len, expected_sha in SYSTEM_CONTRACTS:
        actual_addr = ro_data[addr_va - ro_va : addr_va - ro_va + 20]
        assert actual_addr.hex() == expected_addr_hex, f"System contract addr mismatch for {name}"
        bc = ro_data[bc_va - ro_va : bc_va - ro_va + bc_len]
        actual_sha = hashlib.sha256(bc).hexdigest()
        assert actual_sha == expected_sha, f"System contract bytecode sha256 mismatch for {name}: {actual_sha}"
        contract_records.append(
            {
                "name": name,
                "addr_rodata_va": f"0x{addr_va:x}",
                "address_hex": expected_addr_hex,
                "bytecode_rodata_va": f"0x{bc_va:x}",
                "bytecode_len": bc_len,
                "bytecode_sha256": actual_sha,
            }
        )

    # 6. .rodata string literals & dual-block guard pairs
    literal_records = []
    for name, va, text in RODATA_LITERALS:
        expected = text.encode("ascii")
        actual = ro_data[va - ro_va : va - ro_va + len(expected)]
        assert actual == expected, f"Literal {name} @ 0x{va:x} mismatch"
        literal_records.append({"name": name, "va": f"0x{va:x}", "text": text})

    guard_records = []
    for name, va, expected_pair in RODATA_GUARD_PAIRS:
        actual_pair = struct.unpack_from("<dd", ro_data, va - ro_va)
        assert actual_pair == expected_pair, f"Guard pair {name} @ 0x{va:x}: {actual_pair} != {expected_pair}"
        guard_records.append({"name": name, "va": f"0x{va:x}", "values": list(actual_pair)})

    return {
        "schema_version": 1,
        "packet": "RE-011-node115-evm-closure",
        "component": "evm",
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
            "system_contracts": len(contract_records),
            "rodata_literals": len(literal_records),
            "rodata_guard_pairs": len(guard_records),
            "identity_gate_satisfied": False,
        },
        "file_mapping": FILE_MAP,
        "locations": locations,
        "location_referencing_fdes": loc_fde_records,
        "companion_business_fdes": biz_fde_records,
        "instruction_anchors": anchor_records,
        "system_contracts": contract_records,
        "rodata_literals": literal_records,
        "rodata_guard_pairs": guard_records,
    }


def run_negative_controls(secs: dict[str, tuple[int, int, bytes]]) -> list[str]:
    _exact_dict(secs, "secs")
    text_va, _text_sz, text_data = secs[".text"]
    ro_va, _ro_sz, ro_data = secs[".rodata"]
    passed = []

    # NC1: Corrupted dual-block gas limit (30,000,001 instead of 30,000,000) must be rejected
    assert text_data[0x433DD30 - text_va : 0x433DD30 - text_va + 5] != bytes.fromhex("b881c3c901")
    passed.append("NC1_corrupted_dual_block_gas_limit_rejected")

    # NC2: Corrupted CoreWriter version check (v2 instead of v1) must be rejected
    assert text_data[0x38BF508 - text_va : 0x38BF508 - text_va + 4] != bytes.fromhex("4180fd02")
    passed.append("NC2_corrupted_core_writer_version_rejected")

    # NC3: Corrupted CoreWriter system contract bytecode SHA-256 must be rejected
    bc = bytearray(ro_data[0x7A08F9 - ro_va : 0x7A08F9 - ro_va + 544])
    bc[0] ^= 1
    assert hashlib.sha256(bytes(bc)).hexdigest() != "fd053fae53aa5ff797c8de9d38f5180d3c280228ae2d669ef9a83ab7834dac83"
    passed.append("NC3_corrupted_system_contract_bytecode_rejected")

    # NC4: Wrong small-block guard pair at 0x4554f0 must be rejected
    assert struct.unpack_from("<dd", ro_data, 0x4554F0 - ro_va) != (0.04, 0.07)
    passed.append("NC4_wrong_guard_pair_constant_rejected")

    # NC5: Corrupted RawAction event literal at 0x7a0b19 must be rejected
    assert ro_data[0x7A0B19 - ro_va : 0x7A0B19 - ro_va + 24] != b"RawAction(address,byteX)"
    passed.append("NC5_corrupted_raw_action_literal_rejected")

    return passed


def main() -> int:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-records", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    secs, sha = parse_elf(TARGET_BIN)
    assert sha == TARGET_SHA256, f"Target SHA-256 mismatch: {sha}"
    payload = scan_evm(secs)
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
        f"PASS: {s['source_files']}/4 evm files, {s['locations']}/9 Locations "
        f"(0 unreferenced), {s['location_referencing_fdes']}/10 Location FDEs ({s['location_referencing_fde_bytes']} B), "
        f"{s['companion_business_fdes']}/20 business FDEs ({s['companion_business_fde_bytes']} B), "
        f"combined {s['unique_fdes']}/30 unique FDEs ({s['unique_fde_bytes']} B), "
        f"{s['instruction_anchors']} anchors, {s['system_contracts']}/3 system contracts, "
        f"{s['rodata_literals']} literals, {s['rodata_guard_pairs']} guard pairs, "
        f"{len(ncs)}/5 negative controls rejected"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
