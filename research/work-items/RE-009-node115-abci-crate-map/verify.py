#!/usr/bin/env python3
"""Static verifier for RE-009-node115-abci-crate-map.

Authenticates node #115 (artifacts/node/115/hl-node), maps all 4 observed
`l1/src/abci/*.rs` diagnostic source paths (`abci_hash.rs`, `engine.rs`,
`hash_signature_tracker.rs`, `state.rs`), verifies all 57 `Location` records,
their enclosing FDE extents, 24 instruction anchors, and 10 `.rodata` diagnostic
literals, plus 6 negative/corruption controls.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
RECORDS_PATH = PACKET_DIR / "records.json"

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105896032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

ABCI_FILES = [
    "l1/src/abci/abci_hash.rs",
    "l1/src/abci/engine.rs",
    "l1/src/abci/hash_signature_tracker.rs",
    "l1/src/abci/state.rs",
]

# All 57 Location records across the 4 l1/src/abci/*.rs files in node #115.
EXPECTED_LOCATIONS = [
    ("l1/src/abci/abci_hash.rs", 28, 37, 0x644D5C0),
    ("l1/src/abci/abci_hash.rs", 28, 37, 0x64AA290),
    ("l1/src/abci/engine.rs", 168, 13, 0x64510D8),
    ("l1/src/abci/engine.rs", 168, 13, 0x64B7F58),
    ("l1/src/abci/engine.rs", 169, 13, 0x6451060),
    ("l1/src/abci/engine.rs", 169, 13, 0x64B7EE0),
    ("l1/src/abci/engine.rs", 170, 13, 0x6451078),
    ("l1/src/abci/engine.rs", 170, 13, 0x64B7EF8),
    ("l1/src/abci/engine.rs", 171, 13, 0x6451090),
    ("l1/src/abci/engine.rs", 171, 13, 0x64B7F10),
    ("l1/src/abci/engine.rs", 172, 13, 0x64510A8),
    ("l1/src/abci/engine.rs", 172, 13, 0x64B7F28),
    ("l1/src/abci/engine.rs", 175, 17, 0x64510C0),
    ("l1/src/abci/engine.rs", 175, 17, 0x64B7F40),
    ("l1/src/abci/engine.rs", 262, 17, 0x6451130),
    ("l1/src/abci/engine.rs", 262, 17, 0x64B7FB0),
    ("l1/src/abci/engine.rs", 316, 46, 0x6451100),
    ("l1/src/abci/engine.rs", 316, 46, 0x64B7F80),
    ("l1/src/abci/engine.rs", 332, 25, 0x649C468),
    ("l1/src/abci/engine.rs", 339, 17, 0x649C450),
    ("l1/src/abci/engine.rs", 431, 21, 0x6451048),
    ("l1/src/abci/engine.rs", 431, 21, 0x64B7EC8),
    ("l1/src/abci/engine.rs", 514, 35, 0x646E840),
    ("l1/src/abci/engine.rs", 557, 17, 0x6479CE0),
    ("l1/src/abci/hash_signature_tracker.rs", 107, 28, 0x643B2F0),
    ("l1/src/abci/hash_signature_tracker.rs", 107, 28, 0x64BC860),
    ("l1/src/abci/hash_signature_tracker.rs", 123, 32, 0x643B308),
    ("l1/src/abci/hash_signature_tracker.rs", 123, 32, 0x64BC878),
    ("l1/src/abci/hash_signature_tracker.rs", 174, 42, 0x643B2C0),
    ("l1/src/abci/hash_signature_tracker.rs", 174, 42, 0x64BC830),
    ("l1/src/abci/hash_signature_tracker.rs", 184, 22, 0x643B2D8),
    ("l1/src/abci/hash_signature_tracker.rs", 184, 22, 0x64BC848),
    ("l1/src/abci/state.rs", 76, 77, 0x6476750),
    ("l1/src/abci/state.rs", 79, 100, 0x6476778),
    ("l1/src/abci/state.rs", 82, 21, 0x6476790),
    ("l1/src/abci/state.rs", 102, 40, 0x64767D8),
    ("l1/src/abci/state.rs", 113, 9, 0x64767C0),
    ("l1/src/abci/state.rs", 123, 37, 0x64767A8),
    ("l1/src/abci/state.rs", 151, 17, 0x6437460),
    ("l1/src/abci/state.rs", 151, 17, 0x649D9C8),
    ("l1/src/abci/state.rs", 151, 35, 0x6437478),
    ("l1/src/abci/state.rs", 151, 35, 0x649D9E0),
    ("l1/src/abci/state.rs", 161, 83, 0x649D9F8),
    ("l1/src/abci/state.rs", 193, 56, 0x6437490),
    ("l1/src/abci/state.rs", 193, 56, 0x649DA10),
    ("l1/src/abci/state.rs", 195, 17, 0x64374A8),
    ("l1/src/abci/state.rs", 195, 17, 0x649DA28),
    ("l1/src/abci/state.rs", 195, 64, 0x64374C0),
    ("l1/src/abci/state.rs", 195, 64, 0x649DA40),
    ("l1/src/abci/state.rs", 201, 9, 0x642D338),
    ("l1/src/abci/state.rs", 201, 9, 0x64AA230),
    ("l1/src/abci/state.rs", 201, 32, 0x642D350),
    ("l1/src/abci/state.rs", 201, 32, 0x64AA248),
    ("l1/src/abci/state.rs", 340, 21, 0x642D368),
    ("l1/src/abci/state.rs", 340, 21, 0x64AA260),
    ("l1/src/abci/state.rs", 460, 78, 0x642D310),
    ("l1/src/abci/state.rs", 460, 78, 0x64AA208),
]

EXPECTED_FDES = [
    ("abci_hash_live", 0x2BB37C0, 0x2BB39C3),
    ("abci_hash_slow_1", 0x548D8C0, 0x548DAC3),
    ("abci_hash_slow_2", 0x548DAD0, 0x548DCD3),
    ("engine_apply_live", 0x2D23610, 0x2D2561C),
    ("engine_apply_slow_1", 0x5A04E40, 0x5A065F8),
    ("engine_apply_slow_2", 0x5A06600, 0x5A07EB6),
    ("engine_end_root_live", 0x2D25620, 0x2D275C3),
    ("engine_end_root_slow_1", 0x5A07EC0, 0x5A0871C),
    ("engine_end_root_slow_2", 0x5A08720, 0x5A08F7C),
    ("engine_evm_maintenance", 0x4D98C40, 0x4D98F80),
    ("engine_tar_evm", 0x38C40F0, 0x38C51EE),
    ("engine_straggler_evm", 0x3D5DCA0, 0x3D5DFB0),
    ("tracker_watermark_1", 0x27604D0, 0x27605CD),
    ("tracker_watermark_2", 0x27605D0, 0x27606CD),
    ("tracker_record_live_l1", 0x27606D0, 0x2760BBC),
    ("tracker_record_live_abci", 0x2760BC0, 0x27610AC),
    ("tracker_record_slow_abci", 0x5AFADD0, 0x5AFB3A3),
    ("state_restore_l76_82", 0x3C12800, 0x3C12AF5),
    ("state_loader_l123", 0x3C13520, 0x3C13609),
    ("state_serialize_l151_live", 0x26A2C80, 0x26A326E),
    ("state_hash_l193_live", 0x26A2810, 0x26A2C7E),
    ("state_freeze_l201_live", 0x22ED1F0, 0x22ED70A),
    ("state_helper_l340_live", 0x229B760, 0x229B88E),
    ("state_exec_l460_live", 0x22EC9B0, 0x22ED1EC),
]

EXPECTED_ANCHORS = [
    (0x2BB3897, "488d15229d8903", "abci_hash_live", "reference abci_hash.rs:28 Location"),
    (0x2BB38B7, "498b4728", "abci_hash_live", "read state height [r15+0x28]"),
    (0x2BB38E9, "e852911900", "abci_hash_live", "emit computed abci hash record"),
    (0x5A07EE2, "48b8917efb3a70ce88d2", "engine_end_root_slow_1", "magic multiplier for height % 10000 == 0"),
    (0x5A07EF0, "48c1c804", "engine_end_root_slow_1", "ror 4 for height % 10000 == 0"),
    (0x5A07EF4, "48b9cc10c7bab88d0600", "engine_end_root_slow_1", "upper bound 0x68db8bac710cc for % 10000"),
    (0x5A07F0C, "4c39bef0100000", "engine_end_root_slow_1", "compare hardfork height [S+0x10f0]"),
    (0x5A07F85, "488b8ec8390000", "engine_end_root_slow_1", "load periodic root cadence [S+0x39c8]"),
    (0x4D98C61, "85f6", "engine_evm_maintenance", "branch tar (flag!=0) vs prune (flag==0)"),
    (0x4D98CFA, "488d051e326bfb", "engine_evm_maintenance", "reference 'tar_evm_checkpoints failed: '"),
    (0x4D98D51, "be64000000", "engine_evm_maintenance", "prune_lowest_evm_checkpoints keep=100 (0x64)"),
    (0x4D98D9F, "488d05b7026afb", "engine_evm_maintenance", "reference 'prune_lowest_evm_checkpoints failed'"),
    (0x38C479E, "48b85555555555555505", "engine_tar_evm", "capacity bound in daily tar builder"),
    (0x27605E4, "488b8780000000", "tracker_watermark_2", "load running max watermark [tracker+0x80]"),
    (0x2760627, "493b5c2410", "tracker_watermark_2", "compare height against seal target"),
    (0x276063A, "4881eb50c30000", "tracker_watermark_2", "saturating cutoff height - 50000 (0xc350)"),
    (0x5AFB227, "4939c7", "tracker_record_slow_abci", "slow watermark unsigned max compare"),
    (0x5AFB284, "4881ea50c30000", "tracker_record_slow_abci", "slow saturating cutoff height - 50000"),
    (0x3C128CA, "498b442428", "state_restore_l76_82", "load persisted checkpoint height [S+0x28]"),
    (0x3C128D4, "4c39f8", "state_restore_l76_82", "compare persisted height against requested"),
    (0x3C1352F, "488d1572328602", "state_loader_l123", "reference state.rs:123:37 Location"),
    (0x3C1353B, "4883f801", "state_loader_l123", "compare loader tag with 1"),
    (0x22ED1F0, "55", "state_freeze_l201_live", "state freeze-height check entry"),
    (0x22EC9C9, "3da2010000", "state_exec_l460_live", "compare action result against 0x1a2 success"),
]

EXPECTED_RODATA_LITERALS = [
    (0x44BF20, "tar_evm_checkpoints failed: "),
    (0x43905E, "prune_lowest_evm_checkpoints failed"),
    (0x7A1478, "no evm state checkpoints to tar"),
    (0x7A1497, "TAR_COMPLETE"),
    (0x7A14AB, "daily evm checkpoint tar already exists, skipping"),
    (0x7BD544, "straggler evm state checkpoint"),
    (0x5F41D3, "computed exchange abci hash"),
    (0x5F41EE, "serialized abci state"),
    (0x5EADC8, "linked abci state"),
    (0x5EADD9, "assertion failed: freeze_height >="),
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
    _exact_list(ABCI_FILES, "abci files")
    _exact_pinned(ABCI_FILES, "abci files")
    _exact_list(EXPECTED_ANCHORS, "expected anchors")
    _exact_pinned(EXPECTED_ANCHORS, "expected anchors")
    _exact_list(EXPECTED_FDES, "expected fdes")
    _exact_pinned(EXPECTED_FDES, "expected fdes")
    _exact_list(EXPECTED_LOCATIONS, "expected locations")
    _exact_pinned(EXPECTED_LOCATIONS, "expected locations")
    _exact_list(EXPECTED_RODATA_LITERALS, "expected rodata literals")
    _exact_pinned(EXPECTED_RODATA_LITERALS, "expected rodata literals")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(ROOT, "root")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def load_elf(target_path: Path):
    _exact_path(target_path, "target_path")
    data = target_path.read_bytes()
    if len(data) != TARGET_SIZE:
        raise ValueError(f"size mismatch {len(data)} != {TARGET_SIZE}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARGET_SHA256:
        raise ValueError(f"sha256 mismatch {digest}")
    sections, header = unwind_index(data)
    _, fdes = eh_frame_records(data, sections)
    indexed = {(r["start"], r["fde"]) for r in header}
    bounds = {(r["start"], r["end"]) for r in fdes if (r["start"], r["fde"]) in indexed}
    by_name = {s["name"]: s for s in sections}
    rela = by_name[".rela.dyn"]
    relocs = {
        slot: addend
        for slot, info, addend in struct.iter_unpack(
            "<QQq", data[rela["offset"] : rela["offset"] + rela["size"]]
        )
        if (info & 0xFFFFFFFF) == 8
    }
    return data, sections, bounds, relocs


def read_va(data: bytes, sections: list, va: int, size: int) -> bytes:
    _exact_image_data(data, "data")
    if type(sections) not in (list, tuple):
        raise ValueError("sections must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    sec = next((s for s in sections if s["address"] <= va and va + size <= s["address"] + s["size"]), None)
    if sec is None or sec["offset"] == 0:
        raise ValueError(f"VA 0x{va:x}..0x{va+size:x} not file-backed")
    off = sec["offset"] + (va - sec["address"])
    return data[off : off + size]


def build_records() -> dict:
    return {
        "target": {"path": TARGET_REL, "size": TARGET_SIZE, "sha256": TARGET_SHA256},
        "source_files": ABCI_FILES,
        "locations": [
            {"file": f, "line": ln, "col": col, "slot": f"0x{slot:x}"}
            for f, ln, col, slot in EXPECTED_LOCATIONS
        ],
        "fdes": [
            {"name": n, "start": f"0x{s:x}", "end": f"0x{e:x}"}
            for n, s, e in EXPECTED_FDES
        ],
        "anchors": [
            {"va": f"0x{va:x}", "bytes": hx, "fde": fde, "role": role}
            for va, hx, fde, role in EXPECTED_ANCHORS
        ],
        "rodata_literals": [
            {"va": f"0x{va:x}", "text": txt}
            for va, txt in EXPECTED_RODATA_LITERALS
        ],
    }


def verify_record_dict(data: bytes, sections: list, bounds: set, relocs: dict, record: dict) -> dict:
    _exact_image_data(data, "data")
    if type(sections) not in (list, tuple):
        raise ValueError("sections must be an exact list or tuple")
    if type(bounds) is not set:
        raise ValueError("bounds must be an exact set")
    _exact_dict(relocs, "relocs")
    _exact_dict(record, "record")
    seen_files = set()
    for loc in record["locations"]:
        slot = int(loc["slot"], 16)
        expected_file = loc["file"].encode("utf-8")
        str_va = relocs.get(slot)
        if str_va is None:
            raise ValueError(f"Location slot 0x{slot:x} missing relocation")
        flen, line, col = struct.unpack("<QII", read_va(data, sections, slot + 8, 16))
        actual_file = read_va(data, sections, str_va, flen)
        if actual_file != expected_file or line != loc["line"] or col != loc["col"]:
            raise ValueError(
                f"Location 0x{slot:x} mismatch: {actual_file!r}:{line}:{col} != {expected_file!r}:{loc['line']}:{loc['col']}"
            )
        seen_files.add(loc["file"])
    if sorted(seen_files) != sorted(record["source_files"]):
        raise ValueError(f"abci source file coverage mismatch: {sorted(seen_files)}")

    fde_map = {}
    for fde in record["fdes"]:
        s, e = int(fde["start"], 16), int(fde["end"], 16)
        if (s, e) not in bounds:
            raise ValueError(f"FDE {fde['name']} 0x{s:x}..0x{e:x} not in indexed .eh_frame")
        fde_map[fde["name"]] = (s, e)

    for anc in record["anchors"]:
        va = int(anc["va"], 16)
        expected = bytes.fromhex(anc["bytes"])
        s, e = fde_map[anc["fde"]]
        if not (s <= va < va + len(expected) <= e):
            raise ValueError(f"anchor 0x{va:x} outside FDE {anc['fde']}")
        actual = read_va(data, sections, va, len(expected))
        if actual != expected:
            raise ValueError(f"anchor 0x{va:x} bytes mismatch: {actual.hex()} != {expected.hex()}")

    for lit in record["rodata_literals"]:
        va = int(lit["va"], 16)
        exp = lit["text"].encode("utf-8")
        act = read_va(data, sections, va, len(exp))
        if act != exp:
            raise ValueError(f"rodata literal 0x{va:x} mismatch: {act!r} != {exp!r}")

    return {
        "source_files": len(seen_files),
        "locations": len(record["locations"]),
        "fdes": len(fde_map),
        "anchors": len(record["anchors"]),
        "literals": len(record["rodata_literals"]),
    }


def run_negative_controls(data, sections, bounds, relocs, record) -> int:
    _exact_image_data(data, "data")
    if type(sections) not in (list, dict):
        raise ValueError("sections must be an exact list or dict")
    if type(bounds) is not set:
        raise ValueError("bounds must be an exact set")
    _exact_dict(relocs, "relocs")
    _exact_dict(record, "record")
    def clone():
        return json.loads(json.dumps(record))

    controls = []
    # 1. Bad Location line
    c1 = clone()
    c1["locations"][0]["line"] += 1
    controls.append(("bad_location_line", c1))
    # 2. Bad % 10000 magic multiplier
    c2 = clone()
    c2["anchors"][3]["bytes"] = "48b8927efb3a70ce88d2"
    controls.append(("bad_cadence_multiplier", c2))
    # 3. Bad prune keep count (100 -> 99)
    c3 = clone()
    c3["anchors"][10]["bytes"] = "be63000000"
    controls.append(("bad_prune_keep_100", c3))
    # 4. Bad tracker prune window 50000
    c4 = clone()
    c4["anchors"][15]["bytes"] = "4881eb4fc30000"
    controls.append(("bad_tracker_prune_window", c4))
    # 5. Bad action success code 0x1a2
    c5 = clone()
    c5["anchors"][23]["bytes"] = "3da3010000"
    controls.append(("bad_action_success_code", c5))
    # 6. Bad rodata literal
    c6 = clone()
    c6["rodata_literals"][3]["text"] = "TAR_COMPLETZ"
    controls.append(("bad_tar_complete_literal", c6))

    for name, mutated in controls:
        try:
            verify_record_dict(data, sections, bounds, relocs, mutated)
        except ValueError:
            continue
        raise AssertionError(f"negative control {name} passed")
    return len(controls)


def main() -> int:
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / TARGET_REL)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    data, sections, bounds, relocs = load_elf(args.target)
    record = build_records() if args.write or not RECORDS_PATH.is_file() else json.loads(RECORDS_PATH.read_text())
    stats = verify_record_dict(data, sections, bounds, relocs, record)
    if args.write:
        RECORDS_PATH.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    rejected = run_negative_controls(data, sections, bounds, relocs, record)
    print(
        f"RE-009-node115-abci-crate-map verified: "
        f"{stats['source_files']}/4 abci files, {stats['locations']} Locations, "
        f"{stats['fdes']} FDEs, {stats['anchors']} anchors, {stats['literals']} literals, "
        f"{rejected}/{rejected} negative controls rejected."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
