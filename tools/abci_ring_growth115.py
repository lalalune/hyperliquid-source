#!/usr/bin/env python3
"""Extract the node 115 result-ring growth and cleanup boundary, without executing it."""

import argparse
from bisect import bisect_left
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections, unwind_index
from fde_extents import eh_frame_records, uleb

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OLD_SHA = '3b7179cd967d1b13b683e05debfc685ad4c750e918226402d5d575eff1c0459f'
MASK64 = (1 << 64) - 1

# This is an explicit selection, not a scan or a function census. The hashes
# pin complete unwind-described ranges; FDEs are not source boundaries.
OWNED = (
    ('reposition_after_grow', 0x5800d70, 0x5800e08,
     'a9d698bb78710fe95a29371d52c95feb25390d4d703a40832c1198526b48214e'),
    ('capacity_grow', 0x5962d20, 0x5962d84,
     '4fe9418711a8c4f779dc1f0c4c25f256c94aed68f030924347b110da6f11ae00'),
)

# The selected complete instructions are byte pinned, not discovered by a
# disassembler or a pattern scan. Context is from previously proposed work.
WINDOWS = (
    ('reposition_entry', 'new', 0x5800d70, '41574156534889fb4c8b37ff15cfb1ce00'),
    ('no_wrap_test', 'new', 0x5800d81, '488b7310488b53184c89f04829d04839c67651'),
    ('wrapped_choice', 'new', 0x5800d94, '4c8b3b4c89f04829f04829c24839d00f96c14c89ff4c29f74839d7400f92c74008cf4080ff01752f'),
    ('move_tail', 'new', 0x5800dbc, '4929c7488b4b0848c1e6064801ce4c89ff48c1e7064801cf48c1e0064889c2ff1587e7cd004c897b10'),
    ('normal_return', 'new', 0x5800de5, '5b415e415fc3'),
    ('move_prefix', 'new', 0x5800deb, '488b730849c1e6064901f648c1e2064c89f75b415e415fff2500e7cd00'),
    ('capacity_setup', 'new', 0x5962d20, '4156534883ec184889fb488b37488d04364883f80541be040000004c0f43f0488b57084889e741b80800000041b9400000004c89f1'),
    ('capacity_result_test', 'new', 0x5962d55, 'e8f6080000833c24017414'),
    ('capacity_publish', 'new', 0x5962d60, '488b442408488943084c89334883c4185b415ec3'),
    ('capacity_failure', 'new', 0x5962d74, '488b7c2408488b742410ff1514c7b700'),
    ('after_failure_call', 'new_boundary', 0x5962d84, 'cc'),
    ('lookup_and_threshold', 'prior_context', 0x4dd0177, 'e8548ba2004885c00f95c1498b77184883fe40400f93c74084f90f8490000000'),
    ('insert_call', 'prior_context', 0x4dd0260, '488d4424104c89ff4889d64889d34889c2e80aa1a100'),
    ('full_ring_call', 'prior_context', 0x57ea38b, '4c8b47184c39c60f87e30000004989f64989ff488b3f4939f875104c89ffff15b1bacf00498b3f4d8b4718'),
    ('bad_index_exit', 'prior_context', 0x57ea47b, '488d3d39c014fb488d156768cc00be27000000ff152452cf000f0b'),
    ('insert_unwind_landing', 'prior_context', 0x57ea496, '4989c64889dfe83f00ffff4c89f7e8a765c000'),
    ('loader_location', 'prior_context', 0x3c1352f, '488d1572328602e8d5ae61004883f8017546'),
    ('begin_state_stores', 'prior_context', 0x5483fd3, '498b752848ffc648c7c2ffffffff480f45d64989552849c745000000000049894d3049898d7819000049898d981a0000'),
    ('collector_row_loads', 'prior_context', 0x5b78628, '48c1e206488b0c170f104417180f298424800000000f104417080f29442470488b4417280f10441730'),
)

# kind determines the exact opcode and displacement width. Only these selected
# aligned instructions are decoded; there is no whole-section caller census.
TRANSFERS = (
    ('reposition_calls_capacity', 'new', 0x5800d7b, 'call_slot', 0x64ebf50),
    ('already_contiguous', 'new', 0x5800d92, 'jbe8', 0x5800de5),
    ('choose_prefix', 'new', 0x5800dba, 'jne8', 0x5800deb),
    ('move_tail', 'new', 0x5800ddb, 'call_slot', 0x64df568),
    ('move_prefix', 'new', 0x5800e02, 'jmp_slot', 0x64df508),
    ('allocate_boundary', 'new', 0x5962d55, 'call', 0x5963650),
    ('tag_one_failure', 'new', 0x5962d5e, 'je8', 0x5962d74),
    ('failure_boundary', 'new', 0x5962d7e, 'call_slot', 0x64df498),
    ('previous_lookup', 'prior_context', 0x4dd0177, 'call', 0x57f8cd0),
    ('previous_insert', 'prior_context', 0x4dd0271, 'call', 0x57ea380),
    ('previous_bad_index', 'prior_context', 0x57ea392, 'ja32', 0x57ea47b),
    ('previous_not_full', 'prior_context', 0x57ea3a4, 'jne8', 0x57ea3b6),
    ('previous_growth', 'prior_context', 0x57ea3a9, 'call_slot', 0x64e5e60),
    ('previous_index_failure', 'prior_context', 0x57ea48e, 'call_slot', 0x64df6b8),
    ('previous_landing_drop', 'prior_context', 0x57ea49c, 'call', 0x57da4e0),
    ('previous_landing_resume', 'prior_context', 0x57ea4a4, 'call', 0x63f0a50),
    ('previous_location_ref', 'prior_context', 0x3c1352f, 'lea_rdx', 0x64767a8),
)

# The first slot is the prior insertion boundary; all other bindings are used
# by the new helpers. Shared external bindings and error targets remain helpers.
SLOTS = (
    ('prior_insertion_grow', 'prior_context', 0x64e5e60, 8, 0x5800d70, ''),
    ('capacity_grow', 'new_edge', 0x64ebf50, 8, 0x5962d20, ''),
    ('tail_memmove', 'shared_boundary', 0x64df568, 6, 0, 'memmove'),
    ('prefix_memcpy', 'shared_boundary', 0x64df508, 6, 0, 'memcpy'),
    ('failure_boundary', 'shared_boundary', 0x64df498, 8, 0x141e264, ''),
    ('location_path', 'prior_context', 0x64767a8, 8, None, ''),
)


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
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_str(OLD_SHA, "old sha")
    _exact_tuple(OWNED, "owned")
    _exact_pinned(OWNED, "owned")
    _exact_path(ROOT, "root")
    _exact_tuple(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA, "target sha")
    _exact_tuple(TRANSFERS, "transfers")
    _exact_pinned(TRANSFERS, "transfers")
    _exact_tuple(WINDOWS, "windows")
    _exact_pinned(WINDOWS, "windows")

def sha(data):
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


def authenticate(data, expected):
    _exact_image_data(data, "data")
    _exact_str(expected, "expected")
    actual = sha(data)
    if actual != expected:
        raise ValueError('input SHA-256 mismatch')
    return actual


def unique_section(secs, name):
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_str(name, "name")
    matches = [s for s in secs if s['name'] == name and s['type'] != 8]
    if len(matches) != 1:
        raise ValueError('missing, duplicate, or fileless section: ' + name)
    return matches[0]


def file_offset(data, secs, va, size):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    if type(va) is not int or type(size) is not int or va < 0 or size <= 0:
        raise ValueError('invalid address or size')
    matches = [s for s in secs if s['type'] != 8 and s['flags'] & 2
               and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError('address is not in one allocated file-backed section')
    sec = matches[0]
    off = sec['offset'] + va - sec['address']
    if off < 0 or off + size > len(data):
        raise ValueError('mapped file range outside input')
    return off


def read_va(data, secs, va, size):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    off = file_offset(data, secs, va, size)
    return data[off:off + size]


def check_window(actual, expected):
    if type(actual) not in (bytes, bytearray, memoryview):
        raise ValueError("actual must be an exact byte buffer")
    if type(expected) is bool or type(expected) is float or (isinstance(expected, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(expected) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("expected must be exact")
    if bytes(actual) != bytes.fromhex(expected):
        raise ValueError('selected instruction bytes changed')


def check_window_partition(windows):
    """Require the new byte windows to partition both selected FDE intervals."""
    if type(windows) not in (list, tuple):
        raise ValueError("windows must be an exact list or tuple")
    for _, scope, va, _ in windows:
        if scope == 'new' and sum(start <= va < end for _, start, end, _ in OWNED) != 1:
            raise ValueError('new window is outside the selected FDEs')
    for _, start, end, _ in OWNED:
        spans = sorted((va, va + len(expected) // 2)
                       for _, scope, va, expected in windows
                       if scope == 'new' and start <= va < end)
        cursor = start
        for first, last in spans:
            if first != cursor or last <= first or last > end:
                raise ValueError('new FDE windows overlap or leave a gap')
            cursor = last
        if cursor != end:
            raise ValueError('new FDE windows do not reach the end')


def decode_transfer(raw, va, kind):
    _exact_image_data(raw, "raw")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(kind, "kind")
    forms = {
        'call_slot': (b'\xff\x15', 4), 'jmp_slot': (b'\xff\x25', 4),
        'call': (b'\xe8', 4), 'jbe8': (b'\x76', 1),
        'jne8': (b'\x75', 1), 'je8': (b'\x74', 1),
        'ja32': (b'\x0f\x87', 4),
        'lea_rdx': (b'\x48\x8d\x15', 4),
    }
    if kind not in forms:
        raise ValueError('unsupported transfer form')
    prefix, width = forms[kind]
    if len(raw) != len(prefix) + width or not raw.startswith(prefix):
        raise ValueError('transfer opcode or size changed')
    disp = int.from_bytes(raw[len(prefix):], 'little', signed=True)
    return va + len(raw) + disp


def checked_transfer(raw, va, kind, expected):
    _exact_image_data(raw, "raw")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(kind, "kind")
    if type(expected) is bool or type(expected) is float or (isinstance(expected, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(expected) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("expected must be exact")
    target = decode_transfer(raw, va, kind)
    if target != expected:
        raise ValueError('transfer destination changed')
    return target


def relocation_records(data, secs, slots):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    if type(slots) not in (list, tuple):
        raise ValueError("slots must be an exact list or tuple")
    rela = unique_section(secs, '.rela.dyn')
    if rela['type'] != 4 or rela['size'] % 24:
        raise ValueError('malformed rela.dyn length')
    wanted = {item[2] for item in slots}
    if len(wanted) != len(slots):
        raise ValueError('duplicate requested relocation')
    hits = {}
    for off in range(rela['offset'], rela['offset'] + rela['size'], 24):
        target, info, addend = struct.unpack_from('<QQq', data, off)
        if target in wanted:
            if target in hits:
                raise ValueError('duplicate target relocation')
            hits[target] = (off, info & 0xffffffff, info >> 32, addend)
    if set(hits) != wanted:
        raise ValueError('missing relocation')
    dynsym = unique_section(secs, '.dynsym')
    dynstr = unique_section(secs, '.dynstr')
    if dynsym['type'] != 11 or dynstr['type'] != 3 or dynsym['size'] % 24:
        raise ValueError('malformed dynamic symbol table')
    rows = []
    for label, scope, target, typ, expected_addend, expected_name in slots:
        off, found_type, symbol, addend = hits[target]
        if found_type != typ:
            raise ValueError('relocation type changed')
        if typ == 8:
            if symbol or (expected_addend is not None and addend != expected_addend):
                raise ValueError('relative relocation changed')
            name = ''
        else:
            if symbol <= 0 or 24 * (symbol + 1) > dynsym['size']:
                raise ValueError('dynamic symbol index outside table')
            name_offset = struct.unpack_from('<I', data, dynsym['offset'] + symbol * 24)[0]
            if name_offset >= dynstr['size']:
                raise ValueError('dynamic symbol name outside table')
            start = dynstr['offset'] + name_offset
            end = data.find(b'\0', start, dynstr['offset'] + dynstr['size'])
            if end < 0:
                raise ValueError('unterminated dynamic symbol')
            name = data[start:end].decode('ascii')
            if name != expected_name or addend != 0:
                raise ValueError('dynamic symbol or addend changed')
        rows.append((label, scope, target, off, found_type, symbol, addend, name))
    return rows


def select_fdes(data, secs):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _, index = unwind_index(data)
    _, fdes = eh_frame_records(data, secs)
    by_start = {}
    for fde in fdes:
        if fde['start'] in by_start:
            raise ValueError('duplicate FDE start')
        by_start[fde['start']] = fde
    indexed = {row['start']: row for row in index}
    selected = {}
    for role, start, end, expected_hash in OWNED:
        frame = by_start.get(start)
        row = indexed.get(start)
        if frame is None or row is None or frame['fde'] != row['fde'] or frame['end'] != end:
            raise ValueError('selected FDE or header mismatch')
        body = read_va(data, secs, start, end - start)
        if sha(body) != expected_hash:
            raise ValueError('selected FDE body changed')
        selected[role] = (frame, row, body)
    # Context FDE is used only to locate the already recorded exception edge.
    frame = by_start.get(0x57ea380)
    row = indexed.get(0x57ea380)
    if frame is None or row is None or frame['fde'] != row['fde'] or frame['end'] != 0x57ea4af:
        raise ValueError('prior insertion FDE mismatch')
    return selected, frame


def read_exception_rows(data, secs, fde):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_dict(fde, "fde")
    if fde['lsda'] is None:
        raise ValueError('context FDE has no exception table')
    sec = unique_section(secs, '.gcc_except_table')
    if not sec['address'] <= fde['lsda'] < sec['address'] + sec['size']:
        raise ValueError('LSDA outside exception section')
    pos = file_offset(data, secs, fde['lsda'], 1)
    end = sec['offset'] + sec['size']
    if pos + 2 > end or data[pos] != 0xff or data[pos + 1] not in (0xff, 0x9b):
        raise ValueError('unsupported exception header')
    encoding = data[pos + 1]
    pos += 2
    if encoding == 0x9b:
        delta, pos = uleb(data, pos, end)
        table_limit = pos + delta
        if table_limit > end:
            raise ValueError('type table outside exception section')
    else:
        table_limit = end
    if pos >= end or data[pos] != 1:
        raise ValueError('unsupported call-site encoding')
    length, pos = uleb(data, pos + 1, end)
    stop = pos + length
    if stop > end or stop > table_limit:
        raise ValueError('truncated exception table')
    rows = []
    while pos < stop:
        record = pos
        relative, pos = uleb(data, pos, stop)
        span, pos = uleb(data, pos, stop)
        landing, pos = uleb(data, pos, stop)
        action, pos = uleb(data, pos, stop)
        extent = fde['end'] - fde['start']
        if relative + span > extent or (landing and landing >= extent):
            raise ValueError('exception entry outside unwind extent')
        rows.append((record, fde['start'] + relative, fde['start'] + relative + span,
                     fde['start'] + landing if landing else 0, action,
                     bytes(data[record:pos]).hex()))
    return rows


def checked_location(data, secs, reloc_rows, va, expected_line, expected_column):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    if type(reloc_rows) not in (list, tuple):
        raise ValueError("reloc_rows must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(expected_line, "expected_line", 1 << 512, -(1 << 512))
    _exact_int(expected_column, "expected_column", 1 << 512, -(1 << 512))
    loc_rows = [r for r in reloc_rows if r[2] == va]
    if len(loc_rows) != 1:
        raise ValueError('location relocation missing')
    ptr = loc_rows[0][6]
    size, line, column = struct.unpack('<QII', read_va(data, secs, va + 8, 16))
    if not 0 < size <= 256 or line != expected_line or column != expected_column:
        raise ValueError('location fields changed')
    path = bytes(read_va(data, secs, ptr, size))
    suffix = b'l1/src/abci/state.rs'
    if not path.endswith(suffix):
        raise ValueError('location suffix changed')
    return ptr, size, line, column, suffix.decode('ascii')


def capacity_after_growth(capacity, minimum=4):
    _exact_int(capacity, "capacity", 1 << 512, -(1 << 512))
    _exact_int(minimum, "minimum", 1 << 512, -(1 << 512))
    if type(capacity) is not int or type(minimum) is not int \
            or not 0 <= capacity <= MASK64 or minimum != 4:
        raise ValueError('invalid growth inputs')
    doubled = (capacity * 2) & MASK64
    return doubled if doubled >= minimum + 1 else minimum


def branch_plan(capacity, head, length, new_capacity):
    _exact_int(capacity, "capacity", 1 << 512, -(1 << 512))
    _exact_int(head, "head", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    _exact_int(new_capacity, "new_capacity", 1 << 512, -(1 << 512))
    # This model specifies the valid-storage domain; it is not a binary check.
    # Descriptor fields are native u64 words: a bool, float or string is not
    # an exact integer and must not be read as one.
    if any(type(v) is not int for v in (capacity, head, length, new_capacity)):
        raise ValueError('ring descriptor fields must be exact integers')
    if capacity == 0:
        if head != 0 or length != 0:
            raise ValueError('invalid empty descriptor')
    elif not (0 <= head < capacity and 0 <= length <= capacity):
        raise ValueError('invalid ring descriptor')
    if capacity < 0 or new_capacity < capacity or new_capacity > MASK64:
        raise ValueError('invalid new capacity')
    if head <= capacity - length:
        return ('contiguous', head, 0, 0, 0, 0, 0)
    tail = capacity - head
    prefix = length - tail
    extra = new_capacity - capacity
    if tail <= prefix or extra < prefix:
        destination = new_capacity - tail
        return ('tail', destination, head, destination, tail, tail, prefix)
    return ('prefix', head, 0, capacity, prefix, tail, prefix)


def model_growth(capacity, head, length, minimum=4):
    _exact_int(capacity, "capacity", 1 << 512, -(1 << 512))
    _exact_int(head, "head", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    _exact_int(minimum, "minimum", 1 << 512, -(1 << 512))
    new_capacity = capacity_after_growth(capacity, minimum)
    if new_capacity < capacity:
        raise ValueError('wrapped capacity is outside the valid model domain')
    if new_capacity > 8192:
        raise ValueError('synthetic model allocation exceeds its bound')
    # Validate the storage domain before iterating over the supplied length.
    kind, new_head, src, dst, count, tail, prefix = branch_plan(capacity, head, length, new_capacity)
    rows = [None] * new_capacity
    logical_before = [(i, (i * 0x9e3779b1) & 0xffffffff) for i in range(length)]
    for i, item in enumerate(logical_before):
        rows[(head + i) % capacity] = item
    snapshot = rows[src:src + count]
    rows[dst:dst + count] = snapshot
    logical_after = [rows[(new_head + i) % new_capacity] for i in range(length)]
    if logical_after != logical_before:
        raise ValueError('model did not preserve logical rows')
    return {'old_capacity': capacity, 'head': head, 'length': length,
            'new_capacity': new_capacity, 'new_head': new_head, 'branch': kind,
            'source': src, 'destination': dst, 'moved_rows': count,
            'tail': tail, 'prefix': prefix, 'preserved': True}


def make_models(minimum, threshold):
    _exact_int(minimum, "minimum", 1 << 512, -(1 << 512))
    _exact_int(threshold, "threshold", 1 << 512, -(1 << 512))
    counts = {'contiguous': 0, 'tail': 0, 'prefix': 0}
    full = {'contiguous': 0, 'tail': 0, 'prefix': 0}
    count = 0
    for cap in range(threshold):
        heads = range(cap) if cap else (0,)
        for head in heads:
            for length in range(cap + 1):
                result = model_growth(cap, head, length, minimum)
                counts[result['branch']] += 1
                count += 1
                if length == cap:
                    full[result['branch']] += 1
    capacities = sorted(set((0, 1, 2, 3, 4, 8, 16, 31, 32, threshold - 1)))
    examples = []
    for cap in capacities:
        heads = sorted({0, cap // 2, cap - 1}) if cap else [0]
        for head in heads:
            if head >= 0 and (cap == 0 or head < cap):
                examples.append(model_growth(cap, head, cap, minimum))
    # The extra-space arm is observable in the code but cannot occur in the
    # bounded selected path. This row is an explicitly counterfactual input.
    forced = branch_plan(8, 3, 8, 10)
    if forced[0] != 'tail':
        raise ValueError('counterfactual extra-space branch changed')
    return ({'old_capacity_range': [0, threshold - 1], 'valid_descriptors': count,
             'all_branch_counts': counts, 'full_branch_counts': full,
             'full_descriptors': sum(full.values()), 'logical_mismatches': 0,
             'note': 'synthetic models, not captured execution'}, examples,
            {'old_capacity': 8, 'head': 3, 'length': 8, 'new_capacity': 10,
             'branch': forced[0], 'source': forced[2], 'destination': forced[3],
             'moved_rows': forced[4], 'tail': forced[5], 'prefix': forced[6]})


def model_history(keys, minimum, threshold):
    """Conditional synthetic ring lifecycle; prior lookup/move contracts are assumed."""
    if type(keys) not in (list, tuple):
        raise ValueError("keys must be an exact list or tuple")
    _exact_int(minimum, "minimum", 1 << 512, -(1 << 512))
    _exact_int(threshold, "threshold", 1 << 512, -(1 << 512))
    capacity = head = length = 0
    physical = []
    trace = []
    for step, key in enumerate(keys):
        ordered = [physical[(head + i) % capacity] for i in range(length)]
        values = [item[0] for item in ordered]
        if values != sorted(set(values)):
            raise ValueError('synthetic input lost strict key order')
        position = bisect_left(values, key)
        before_capacity, before_head, before_length = capacity, head, length
        growth_kind = 'none'
        if position < length and values[position] == key:
            operation = 'replace'
            physical[(head + position) % capacity] = (key, step)
            expected = ordered[:position] + [(key, step)] + ordered[position + 1:]
        elif length >= threshold:
            operation = 'convert_boundary'
            expected = ordered
        else:
            operation = 'insert'
            expected = ordered[:position] + [(key, step)] + ordered[position:]
            if length == capacity:
                new_capacity = capacity_after_growth(capacity, minimum)
                plan = branch_plan(capacity, head, length, new_capacity)
                growth_kind, new_head, source, destination, moved, _, _ = plan
                physical.extend([None] * (new_capacity - capacity))
                physical[destination:destination + moved] = list(physical[source:source + moved])
                capacity, head = new_capacity, new_head
            # The already studied insertion helper is treated as an assumed
            # logical move contract, not claimed as proven by this packet.
            if length - position >= position:
                new_head = (head - 1) % capacity
                prefix = [physical[(head + i) % capacity] for i in range(position)]
                for i, row in enumerate(prefix):
                    physical[(new_head + i) % capacity] = row
                head = new_head
            else:
                suffix = [physical[(head + i) % capacity] for i in range(position, length)]
                for i, row in enumerate(suffix, start=position + 1):
                    physical[(head + i) % capacity] = row
            physical[(head + position) % capacity] = (key, step)
            length += 1
        actual = [physical[(head + i) % capacity] for i in range(length)]
        if actual != expected:
            raise ValueError('synthetic move lost or reordered a row')
        trace.append((step, key, before_length, before_capacity, before_head, position,
                      operation, growth_kind, length, capacity, head))
        if operation == 'convert_boundary':
            break
    return trace


def tsv(headers, rows):
    if type(headers) not in (list, tuple):
        raise ValueError("headers must be an exact list or tuple")
    if type(rows) not in (list, tuple):
        raise ValueError("rows must be an exact list or tuple")
    out = io.StringIO(newline='')
    writer = csv.writer(out, delimiter='\t', lineterminator='\n')
    writer.writerow(headers)
    writer.writerows(rows)
    return out.getvalue().encode('utf-8')


def json_bytes(obj):
    _exact_result(obj, "obj")
    return (json.dumps(obj, indent=2, sort_keys=True) + '\n').encode('utf-8')


def verify_historical(data):
    _exact_image_data(data, "data")
    authenticate(data, OLD_SHA)
    secs = sections(data)
    rows = relocation_records(data, secs, (
        ('old_location', 'historical', 0x56dfbf8, 8, 0x1dd8eb, ''),
        ('old_callee', 'historical', 0x57755a8, 8, 0x3273810, ''),
    ))
    checked_location(data, secs, rows, 0x56dfbf8, 107, 37)
    _, frames = eh_frame_records(data, secs)
    found = {(f['start'], f['end']) for f in frames}
    if not {(0x32725d0, 0x3272b3a), (0x3273810, 0x327396c)} <= found:
        raise ValueError('historical FDEs changed')
    for va, expected in ((0x3272785, 'ff151d2e5002'), (0x3273856, '488d0d9bc34602'),
                         (0x3273871, '4983fd02')):
        check_window(read_va(data, secs, va, len(expected) // 2), expected)
    if decode_transfer(read_va(data, secs, 0x3272785, 6), 0x3272785, 'call_slot') != 0x57755a8:
        raise ValueError('historical call target changed')


def collect(data):
    _exact_image_data(data, "data")
    _exact_tables()
    authenticate(data, TARGET_SHA)
    secs = sections(data)
    functions, context_fde = select_fdes(data, secs)
    check_window_partition(WINDOWS)
    function_rows = []
    for role, start, end, expected_hash in OWNED:
        fde, index, body = functions[role]
        function_rows.append((role, hex(start), hex(end), hex(file_offset(data, secs, start, end - start)),
                              len(body), hex(fde['fde']), hex(fde['cie']),
                              hex(fde['lsda']) if fde['lsda'] is not None else '-',
                              index['index'], expected_hash, body.hex()))
    windows = []
    for label, scope, va, expected in WINDOWS:
        actual = read_va(data, secs, va, len(expected) // 2)
        check_window(actual, expected)
        windows.append((label, scope, hex(va), hex(file_offset(data, secs, va, len(actual))),
                        len(actual), sha(actual), actual.hex()))
    edges = []
    prefixes = {'call_slot': 2, 'jmp_slot': 2, 'call': 1, 'jbe8': 1, 'jne8': 1,
                'je8': 1, 'ja32': 2, 'lea_rdx': 3}
    for label, scope, va, kind, expected in TRANSFERS:
        width = 1 if kind.endswith('8') else 4
        raw = read_va(data, secs, va, prefixes[kind] + width)
        target = checked_transfer(raw, va, kind, expected)
        edges.append((label, scope, hex(va), hex(file_offset(data, secs, va, len(raw))),
                      kind, raw.hex(), hex(target)))
    relocs = relocation_records(data, secs, SLOTS)
    pointer, size, line, column, suffix = checked_location(data, secs, relocs, 0x64767a8, 123, 37)
    minimum = struct.unpack('<I', read_va(data, secs, 0x5962d37, 4))[0]
    alignment = struct.unpack('<I', read_va(data, secs, 0x5962d48, 4))[0]
    stride = struct.unpack('<I', read_va(data, secs, 0x5962d4e, 4))[0]
    threshold = read_va(data, secs, 0x4dd0189, 1)[0]
    if (minimum, alignment, stride, threshold) != (4, 8, 64, 64):
        raise ValueError('selected operand changed')
    rows = read_exception_rows(data, secs, context_fde)
    matching = [r for r in rows if r[1] <= 0x57ea3a9 and 0x57ea3af <= r[2]]
    if len(matching) != 1 or matching[0][3:] != (0x57ea496, 0, '26ee01960200'):
        raise ValueError('prior call to landing relation changed')
    sweep, examples, forced = make_models(minimum, threshold)
    history = model_history(list(range(threshold - 1, -1, -1)) + [threshold // 2, threshold],
                            minimum, threshold)
    relocation_rows = [(a, b, hex(c), hex(d), e, f, hex(g), h)
                       for a, b, c, d, e, f, g, h in relocs]
    ex = matching[0]
    metadata = {
        'artifact': 'node-115', 'binary_sha256': sha(data),
        'scope': 'selected FDEs and contextual call-site evidence',
        'new_fdes': len(function_rows), 'windows': len(windows),
        'new_windows': sum(x[1] == 'new' for x in windows),
        'transfers': len(edges), 'new_transfers': sum(x[1] == 'new' for x in edges),
        'selected_relocations': len(relocation_rows),
        'prior_callsite_matches': len(matching),
        'minimum_capacity': minimum, 'element_alignment': alignment,
        'element_bytes': stride, 'prior_conversion_threshold': threshold,
        'synthetic_sweep': sweep,
        'synthetic_history_steps': len(history),
    }
    output = {
        'functions.tsv': tsv(('role', 'start_va', 'end_va_exclusive', 'file_offset', 'byte_count', 'fde_va', 'cie_va', 'lsda_va', 'unwind_index', 'sha256', 'raw_hex'), function_rows),
        'windows.tsv': tsv(('label', 'scope', 'va', 'file_offset', 'byte_count', 'sha256', 'raw_hex'), windows),
        'transfers.tsv': tsv(('label', 'scope', 'va', 'file_offset', 'form', 'raw_hex', 'destination_va'), edges),
        'relocations.tsv': tsv(('label', 'scope', 'slot_va', 'record_file_offset', 'type', 'symbol_index', 'addend', 'symbol'), relocation_rows),
        'location.tsv': tsv(('scope', 'location_va', 'location_file_offset', 'string_va', 'string_length', 'line', 'column', 'path_suffix'),
                            [('prior_context', hex(0x64767a8), hex(file_offset(data, secs, 0x64767a8, 24)), hex(pointer), size, line, column, suffix)]),
        'unwind-context.tsv': tsv(('scope', 'lsda_va', 'entry_file_offset', 'begin_va', 'end_va_exclusive', 'landing_va', 'action', 'raw_hex'),
                                  [('prior_context', hex(context_fde['lsda']), hex(ex[0]), hex(ex[1]), hex(ex[2]), hex(ex[3]), ex[4], ex[5])]),
        'synthetic-examples.tsv': tsv(('old_capacity', 'head', 'length', 'new_capacity', 'new_head', 'branch', 'source', 'destination', 'moved_rows', 'tail', 'prefix', 'preserved'),
                                      [tuple(x[k] for k in ('old_capacity', 'head', 'length', 'new_capacity', 'new_head', 'branch', 'source', 'destination', 'moved_rows', 'tail', 'prefix', 'preserved')) for x in examples]),
        'synthetic-counterfactual.json': json_bytes(forced),
        'synthetic-history.tsv': tsv(('step', 'key', 'old_count', 'old_capacity', 'old_head', 'position', 'operation', 'growth_branch', 'new_count', 'new_capacity', 'new_head'), history),
        'summary.json': json_bytes(metadata),
    }
    return output


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--historical-node', type=Path, help='optionally authenticate and cross-check a separate node 94 capture')
    args = parser.parse_args(argv)
    data = TARGET.read_bytes()
    output = collect(data)
    if args.historical_node is not None:
        verify_historical(args.historical_node.read_bytes())
    args.out.mkdir(parents=True, exist_ok=True)
    for name, contents in sorted(output.items()):
        (args.out / name).write_bytes(contents)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, struct.error, UnicodeError) as error:
        print('abci_ring_growth115: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
