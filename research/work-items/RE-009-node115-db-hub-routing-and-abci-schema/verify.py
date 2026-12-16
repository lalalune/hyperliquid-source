#!/usr/bin/env python3
"""Verify RE-009 node #115 DbHub 29-kind 3-shard routing and ABCI state/tracker/engine schema."""

from __future__ import annotations

import argparse
import bisect
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
RECORDS_PATH = Path(__file__).resolve().parent / "records.json"

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032

SHARD_0_MASK = 0x031F_FEFF
SHARD_1_MASK = 0x00E0_0100
PREFIX_TABLE_VA = 0x6479DF0
PREFIX_RODATA_VA = 0x7BD4ED

EXPECTED_29_PREFIXES = [
    "cA", "lu", "nf", "bi", "Ps", "uf", "aT", "rh", "et", "fH",
    "aH", "oh", "ts", "th", "up", "ua", "se", "gP", "de", "dr",
    "vb", "Et", "En", "Eb", "so", "sq", "Ea", "Ec", "Es",
]

EXPECTED_FDES = [
    ("db_hub_live_route_0", 0x3D4C7C0, 0x3D4CBE0),
    ("db_hub_live_route_1", 0x3D4CBE0, 0x3D4D000),
    ("db_hub_live_route_2", 0x3D4D000, 0x3D4D420),
    ("db_hub_slow_route_0", 0x57C58D0, 0x57C5CF0),
    ("hst_serialize_live", 0x275EF30, 0x275F127),
    ("hst_serialize_adu_helper", 0x282D550, 0x282D611),
    ("hst_serialize_h_helper", 0x282CCC0, 0x282CD89),
    ("hst_live_prune_drain", 0x2760030, 0x2760227),
    ("quorum_status_serialize", 0x28A05E0, 0x28A0856),
    ("state_serialize_checkpoint", 0x26A2C80, 0x26A326E),
    ("engine_daily_evm_tar", 0x38C40F0, 0x38C51EE),
    ("engine_straggler_filter", 0x3D5DCA0, 0x3D5DFB0),
]

EXPECTED_ANCHORS = [
    ("db_hub_live_shard0_bt", 0x3D4C7E5, "b8fffe1f03440fa3f8"),
    ("db_hub_live_tier_cmp", 0x3D4C7FA, "4080fd14"),
    ("db_hub_live_shard1_bt", 0x3D4C825, "b80001e000440fa3f8"),
    ("db_hub_live_prefix_lea", 0x3D4C899, "488d0550d572024e8b24f8"),
    ("db_hub_live_shard2_mov", 0x3D4CACB, "41b502"),
    ("db_hub_slow_shard0_bt", 0x57C58F5, "b8fffe1f03440fa3f8"),
    ("db_hub_slow_shard1_bt", 0x57C5935, "b80001e000440fa3f8"),
    ("db_hub_slow_prefix_lea", 0x57C59A9, "488d0588b6ce004e8b24f8"),
    ("hst_ser_tracker_field", 0x275EF7F, "488d35a27be9fd4889e7ba07000000"),
    ("hst_ser_qrs_field", 0x275EFE4, "488d4b48488d35407be9fd4889e7ba03000000"),
    ("hst_ser_hqh_field", 0x275F00F, "488d8b80000000488d35157be9fd4889e7ba15000000"),
    ("hst_ser_htm_field", 0x275F035, "488d4b60488d35077be9fd4889e7ba03000000"),
    ("hst_ser_adu_field", 0x282D564, "488d35df95dcfdba03000000"),
    ("hst_ser_h_field", 0x282CCD4, "488d35729edcfdba01000000"),
    ("hst_live_drain_cutoff", 0x2760048, "488b467831f6482de8030000480f43f0"),
    ("hst_live_drain_stride", 0x27600F0, "49837e200074374983c668"),
    ("quorum_status_N_lit", 0x28A0677, "488d35e5e9d5fdba01000000"),
    ("quorum_status_Q_lit", 0x28A06AD, "488d1556f0d5fd4c8d0daae9d5fd"),
    ("state_dev_null_check", 0x26A2CE4, "48b82f6465762f6e756c493306410fb64e084883f16c4809c1"),
    ("state_rmp_ext_check", 0x26A2DA4, "488d153a2cdcfdb903000000e8ebceeffe"),
    ("state_json_cap_0x80", 0x26A2E1B, "bf80000000"),
    ("engine_daily_tar_lea", 0x38C4478, "488d359c4ab7fc"),
    ("engine_straggler_mfd", 0x3D5DD85, "488d356eea6efc"),
    ("engine_straggler_msg", 0x3D5DE14, "488d0529f7a5fc"),
    ("engine_straggler_bounds", 0x3D5DE80, "488b4424504c3b287326488b04244c3b28721d488b4424484c3b280f86"),
]

EXPECTED_LITERALS = [
    ("db_kind_prefixes_29", 0x7BD4ED, "cAlunfbiPsufaTrhetfHaHohtsthupuasegPdedrvbEtEnEbsosqEaEcEs"),
    ("hst_fields_rodata", 0x5F6B28, "trackerqrshighest_quorum_heighthtmaduh"),
    ("quorum_status_NQ", 0x5FF063, "NOQ"),
    ("rmp_ext", 0x4659E5, "rmp"),
    ("json_indent_2sp", 0x5F3CC0, "  "),
    ("serialized_abci_state", 0x5F41EE, "serialized abci state"),
    ("daily_evm_checkpoints_tpl", 0x438F1D, "/data/daily_evm_checkpoints/"),
    ("marked_for_deletion_tpl", 0x44C7FC, "/MARKED_FOR_DELETION"),
    ("straggler_evm_checkpoint", 0x7BD544, "straggler evm state checkpoint"),
    ("periodic_status_missing", 0x44DB86, "periodic_abci_state_status_base_dir does not exist:"),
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
    _exact_list(EXPECTED_29_PREFIXES, "expected 29 prefixes")
    _exact_pinned(EXPECTED_29_PREFIXES, "expected 29 prefixes")
    _exact_list(EXPECTED_ANCHORS, "expected anchors")
    _exact_pinned(EXPECTED_ANCHORS, "expected anchors")
    _exact_str(EXPECTED_BINARY_SHA256, "expected binary sha256")
    _exact_int(EXPECTED_BINARY_SIZE, "expected binary size", 1 << 512, -(1 << 512))
    _exact_list(EXPECTED_FDES, "expected fdes")
    _exact_pinned(EXPECTED_FDES, "expected fdes")
    _exact_list(EXPECTED_LITERALS, "expected literals")
    _exact_pinned(EXPECTED_LITERALS, "expected literals")
    _exact_path(FDE_TSV, "fde tsv")
    _exact_int(PREFIX_RODATA_VA, "prefix rodata va", 1 << 512, -(1 << 512))
    _exact_int(PREFIX_TABLE_VA, "prefix table va", 1 << 512, -(1 << 512))
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO_ROOT, "repo root")
    _exact_int(SHARD_0_MASK, "shard 0 mask", 1 << 512, -(1 << 512))
    _exact_int(SHARD_1_MASK, "shard 1 mask", 1 << 512, -(1 << 512))

def parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    _exact_image_data(data, "data")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, off
        )
        end = data.find(b"\0", shstr_off + sh_name)
        name = data[shstr_off + sh_name : end].decode("latin1")
        secs[name] = (sh_addr, sh_offset, sh_size)
    return secs


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    if not FDE_TSV.exists():
        return fdes
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                s = int(parts[0], 16) if parts[0].startswith("0x") else int(parts[0])
                e = int(parts[1], 16) if parts[1].startswith("0x") else int(parts[1])
                fdes[s] = e
    return fdes


def read_section_bytes(
    data: bytes, secs: dict[str, tuple[int, int, int]], sec_name: str, va: int, length: int
) -> bytes:
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    _exact_str(sec_name, "sec_name")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    sh_addr, sh_offset, sh_size = secs[sec_name]
    rel = va - sh_addr
    if rel < 0 or rel + length > sh_size:
        raise ValueError(f"VA 0x{va:x}+{length} outside section {sec_name}")
    return data[sh_offset + rel : sh_offset + rel + length]


def extract_rela_prefix_table(
    data: bytes, secs: dict[str, tuple[int, int, int]]
) -> list[dict[str, object]]:
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    _r_addr, r_off, r_sz = secs[".rela.dyn"]
    slot_to_addend: dict[int, int] = {}
    for off in range(r_off, r_off + r_sz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8:
            if PREFIX_TABLE_VA <= r_offset < PREFIX_TABLE_VA + 29 * 8:
                slot_to_addend[r_offset] = r_addend
    rows = []
    for idx in range(29):
        slot = PREFIX_TABLE_VA + idx * 8
        if slot not in slot_to_addend:
            raise ValueError(f"missing R_X86_64_RELATIVE relocation at 0x{slot:x}")
        target = slot_to_addend[slot]
        prefix = read_section_bytes(data, secs, ".rodata", target, 2).decode("ascii")
        if (SHARD_0_MASK >> idx) & 1:
            shard = 0
        elif (SHARD_1_MASK >> idx) & 1:
            shard = 1
        else:
            shard = 2
        rows.append(
            {
                "index": idx,
                "slot_va": f"0x{slot:x}",
                "target_va": f"0x{target:x}",
                "prefix": prefix,
                "shard": shard,
                "core_l1_tier": idx <= 0x14,
            }
        )
    return rows


def build_records(data: bytes) -> dict[str, object]:
    _exact_image_data(data, "data")
    secs = parse_elf_sections(data)
    fde_map = load_fde_map()
    fdes_out = []
    for label, start, end in EXPECTED_FDES:
        if fde_map and fde_map.get(start) != end:
            raise ValueError(
                f"FDE mismatch for {label}: index has {fde_map.get(start)}, expected 0x{end:x}"
            )
        body = read_section_bytes(data, secs, ".text", start, end - start)
        fdes_out.append(
            {
                "label": label,
                "start_va": f"0x{start:x}",
                "end_va": f"0x{end:x}",
                "size": end - start,
                "sha256": hashlib.sha256(body).hexdigest(),
            }
        )

    anchors_out = []
    for label, va, expected_hex in EXPECTED_ANCHORS:
        raw = read_section_bytes(data, secs, ".text", va, len(expected_hex) // 2).hex()
        anchors_out.append({"label": label, "va": f"0x{va:x}", "bytes_hex": raw})

    literals_out = []
    for label, va, expected_text in EXPECTED_LITERALS:
        raw = read_section_bytes(data, secs, ".rodata", va, len(expected_text)).decode("ascii")
        literals_out.append({"label": label, "va": f"0x{va:x}", "text": raw})

    prefix_table = extract_rela_prefix_table(data, secs)
    return {
        "schema_version": 1,
        "work_item": "RE-009-node115-db-hub-routing-and-abci-schema",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        },
        "db_hub_routing": {
            "prefix_table_va": f"0x{PREFIX_TABLE_VA:x}",
            "prefix_rodata_va": f"0x{PREFIX_RODATA_VA:x}",
            "shard_0_mask": f"0x{SHARD_0_MASK:08x}",
            "shard_1_mask": f"0x{SHARD_1_MASK:08x}",
            "core_l1_tier_max_index": 0x14,
            "entries": prefix_table,
        },
        "hash_signature_tracker_schema": {
            "wire_fields": ["tracker", "qrs", "highest_quorum_height", "htm", "adu", "h"],
            "qrs_entry_size_bytes": 0x68,
            "pending_cutoff_window": 1000,
            "quorum_status_tags": ["N", "Q"],
        },
        "checkpoint_serialization": {
            "skip_path": "/dev/null",
            "rmp_extension": "rmp",
            "json_initial_capacity": 0x80,
            "json_indent": "  ",
        },
        "fdes": fdes_out,
        "anchors": anchors_out,
        "literals": literals_out,
    }


def verify_records(records: dict[str, object], data: bytes) -> None:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    tb = records["target_binary"]
    if tb["sha256"] != EXPECTED_BINARY_SHA256 or tb["size"] != EXPECTED_BINARY_SIZE:
        raise ValueError("target_binary metadata mismatch")
    if hashlib.sha256(data).hexdigest() != EXPECTED_BINARY_SHA256:
        raise ValueError("on-disk binary SHA-256 mismatch")

    secs = parse_elf_sections(data)
    routing = records["db_hub_routing"]
    if int(routing["shard_0_mask"], 16) != SHARD_0_MASK:
        raise ValueError("shard_0_mask mismatch")
    if int(routing["shard_1_mask"], 16) != SHARD_1_MASK:
        raise ValueError("shard_1_mask mismatch")
    if (SHARD_0_MASK & SHARD_1_MASK) != 0:
        raise ValueError("shard 0 and shard 1 masks overlap")

    entries = routing["entries"]
    if len(entries) != 29:
        raise ValueError(f"expected 29 db_hub prefix entries, got {len(entries)}")
    live_table = extract_rela_prefix_table(data, secs)
    if entries != live_table:
        raise ValueError("db_hub 29-entry prefix table diverges from ELF .rela.dyn/.rodata")
    if [e["prefix"] for e in entries] != EXPECTED_29_PREFIXES:
        raise ValueError("29-prefix sequence mismatch")
    shard_counts = {0: 0, 1: 0, 2: 0}
    for e in entries:
        shard_counts[e["shard"]] += 1
    if shard_counts != {0: 22, 1: 4, 2: 3}:
        raise ValueError(f"unexpected shard distribution: {shard_counts}")

    fdes = records["fdes"]
    if len(fdes) != len(EXPECTED_FDES):
        raise ValueError("FDE count mismatch")
    for row, (label, start, end) in zip(fdes, EXPECTED_FDES):
        if row["label"] != label or int(row["start_va"], 16) != start or int(row["end_va"], 16) != end:
            raise ValueError(f"FDE descriptor mismatch for {label}")
        body = read_section_bytes(data, secs, ".text", start, end - start)
        if hashlib.sha256(body).hexdigest() != row["sha256"]:
            raise ValueError(f"FDE SHA-256 mismatch for {label}")

    anchors = records["anchors"]
    if len(anchors) != len(EXPECTED_ANCHORS):
        raise ValueError("anchor count mismatch")
    for row, (label, va, expected_hex) in zip(anchors, EXPECTED_ANCHORS):
        if row["label"] != label or int(row["va"], 16) != va or row["bytes_hex"] != expected_hex:
            raise ValueError(f"anchor record mismatch for {label}")
        actual = read_section_bytes(data, secs, ".text", va, len(expected_hex) // 2).hex()
        if actual != expected_hex:
            raise ValueError(f"binary anchor bytes mismatch for {label} at 0x{va:x}")

    literals = records["literals"]
    if len(literals) != len(EXPECTED_LITERALS):
        raise ValueError("literal count mismatch")
    for row, (label, va, expected_text) in zip(literals, EXPECTED_LITERALS):
        if row["label"] != label or int(row["va"], 16) != va or row["text"] != expected_text:
            raise ValueError(f"literal record mismatch for {label}")
        actual = read_section_bytes(data, secs, ".rodata", va, len(expected_text)).decode("ascii")
        if actual != expected_text:
            raise ValueError(f"binary literal mismatch for {label} at 0x{va:x}")

    schema = records["hash_signature_tracker_schema"]
    if schema["wire_fields"] != ["tracker", "qrs", "highest_quorum_height", "htm", "adu", "h"]:
        raise ValueError("HashSignatureTracker wire_fields mismatch")
    if schema["qrs_entry_size_bytes"] != 0x68 or schema["pending_cutoff_window"] != 1000:
        raise ValueError("HashSignatureTracker drain constants mismatch")
    if schema["quorum_status_tags"] != ["N", "Q"]:
        raise ValueError("QuorumStatus tags mismatch")


def run_negative_controls(records: dict[str, object], data: bytes) -> int:
    if type(records) is bool or type(records) is float or (isinstance(records, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(records) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("records must be exact")
    _exact_image_data(data, "data")
    mutations = []

    m1 = copy.deepcopy(records)
    m1["db_hub_routing"]["shard_0_mask"] = "0x031ffefe"
    mutations.append(("corrupted_shard_0_mask", m1))

    m2 = copy.deepcopy(records)
    m2["db_hub_routing"]["entries"][26]["prefix"] = "XX"
    mutations.append(("corrupted_prefix_entry", m2))

    m3 = copy.deepcopy(records)
    m3["fdes"][0]["sha256"] = "0" * 64
    mutations.append(("corrupted_fde_sha256", m3))

    m4 = copy.deepcopy(records)
    m4["anchors"][0]["bytes_hex"] = "90" * (len(m4["anchors"][0]["bytes_hex"]) // 2)
    mutations.append(("corrupted_anchor_bytes", m4))

    m5 = copy.deepcopy(records)
    m5["literals"][0]["text"] = "X" * len(m5["literals"][0]["text"])
    mutations.append(("corrupted_rodata_literal", m5))

    m6 = copy.deepcopy(records)
    m6["hash_signature_tracker_schema"]["wire_fields"] = ["tracker", "qrs"]
    mutations.append(("corrupted_hst_wire_fields", m6))

    for name, mutated in mutations:
        try:
            verify_records(mutated, data)
        except ValueError:
            continue
        raise AssertionError(f"negative control {name} was unexpectedly accepted")
    return len(mutations)


def main() -> int:
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Write records.json deterministically")
    parser.add_argument("--self-test", action="store_true", help="Run negative controls")
    args = parser.parse_args()

    data = BINARY_PATH.read_bytes()
    if args.write:
        records = build_records(data)
        verify_records(records, data)
        RECORDS_PATH.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    else:
        records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        verify_records(records, data)

    neg_count = run_negative_controls(records, data) if args.self_test else 0
    print(
        f"RE-009-node115-db-hub-routing-and-abci-schema verified: "
        f"29/29 db_hub prefixes (22/4/3 shards), {len(EXPECTED_FDES)} FDEs, "
        f"{len(EXPECTED_ANCHORS)} anchors, {len(EXPECTED_LITERALS)} literals"
        + (f", {neg_count}/{neg_count} negative controls rejected." if args.self_test else ".")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
