#!/usr/bin/env python3
"""Bind the node #115 per-user position field `l` to the enum Leverage (108th stage).

Continues the p.p item packet (open PR #6224), which found that the pretty
JSON item writer writes field `l` (+0x0, dword tag at +0x0, payload at +0x4)
with 0x420a0d0 and skips it when the tag is 0 and the payload is 0x14. This
tool binds:

1. the JSON writer 0x420a0d0 and its MessagePack twin 0x4209b80: tag 1
   writes {"I": {"l": u32 +0x4, "u": i64 +0x8}}, any other tag writes
   {"C": u32 +0x4};
2. the only code references to the keys "I" and "u": these two writers;
3. the only callers: 0x448afdc (in the JSON item writer 0x448ae20) and
   0x448ab8f (in 0x448aa30);
4. the four-entry name lists at 0x6483c28 (l, leverage, raw_usd, u) and
   0x6483c68 (C, Cross, I, Isolated), each passed with length 4 to an error
   path, and the three users of the "enum Leverage" message.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import (RELATIVE, SHA256, TARGET, direct_calls, fixed, frame,
                                 read_va, relative_relocations, render, rip_target, text)

PACKET = ROOT / 'research/work-items/RE-008-position-l-field-115'

JSON_WRITER, PACK_WRITER = 0x420a0d0, 0x4209b80
JSON_ITEM, PACK_ITEM = 0x448ae20, 0x448aa30
U32_JSON, I64_JSON, U32_FMT = 0x4648d30, 0x41d5380, 0x46ef430
KEY_JSON, VARIANT_JSON = 0x4713ba0, 0x46708b0
KEY_PACK, U32_PACK, I64_PACK = 0x41c6110, 0x3d517e0, 0x3d50670
FIELD_NAMES, VARIANT_NAMES = 0x6483c28, 0x6483c68

STRINGS = {
    0x7c8413: b'l', 0x7c8414: b'raw_usd', 0x7c841b: b'u', 0x7c841c: b'enum Leverage',
    0x7c842c: b'C', 0x7c84ce: b'Cross', 0x7c84d3: b'I', 0x458f18: b'leverage', 0x459480: b'Isolated',
    0x7d0946: b'l',
}
FIXED = {
    # JSON writer 0x420a0d0
    0x420a0e1: '4c8d7704',              # lea r14, [rdi+4]              (payload)
    0x420a0e5: '833f01',                # cmp dword [rdi], 1            (tag)
    0x420a0e8: '756a',                  # jne 0x420a154                 (C path)
    0x420a12b: '48893c24',              # mov [rsp], rdi
    0x420a197: '4c89742408',            # mov [rsp+8], r14              (C path)
    0x420a236: '4c8b3c24',              # mov r15, [rsp]                (I path)
    0x420a252: 'ba01000000',            # mov edx, 1                    ("I" length)
    0x420a2fd: '498d4f04',              # lea rcx, [r15+4]              (l)
    0x420a36a: '498b7708',              # mov rsi, [r15+8]              (u)
    0x420a499: '488b442408',            # mov rax, [rsp+8]
    0x420a49e: '8b38',                  # mov edi, [rax]                (C value)
    # MessagePack writer 0x4209b80
    0x4209b8e: '4989f7',                # mov r15, rsi
    0x4209b9e: '833e01',                # cmp dword [rsi], 1
    0x4209ba1: '7570',                  # jne 0x4209c13                 (C path)
    0x4209c4e: '418b5704',              # mov edx, [r15+4]              (C value)
    0x4209cca: '418b5704',              # mov edx, [r15+4]              (l)
    0x4209d07: '498b5708',              # mov rdx, [r15+8]              (u)
    # callers
    0x448afd6: '4889df',                # mov rdi, rbx                  (item value +0x0)
    # name-list users: list length 4
    0x420ab71: 'b904000000',
    0x41fe7d5: '41b804000000',
    0x41fe8a3: '41b804000000',
    0x3f7aac5: 'b904000000',
    0x3fb7bd3: 'b904000000',
}
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x420a24b, b'\x48\x8d\x35', 7, 0x7c84d3),
    (0x420a25a, b'\xe8', 5, VARIANT_JSON),
    (0x420a2ec, b'\x48\x8d\x35', 7, 0x7c8413),
    (0x420a301, b'\xe8', 5, U32_JSON),
    (0x420a31a, b'\x48\x8d\x35', 7, 0x7c841b),
    (0x420a32b, b'\xe8', 5, KEY_JSON),
    (0x420a372, b'\xe8', 5, I64_JSON),
    (0x420a440, b'\x48\x8d\x35', 7, 0x7c842c),
    (0x420a44f, b'\xe8', 5, VARIANT_JSON),
    (0x420a4a8, b'\xe8', 5, U32_FMT),
    (0x4209bc4, b'\x48\x8d\x35', 7, 0x7c84d3),
    (0x4209c30, b'\x48\x8d\x35', 7, 0x7c842c),
    (0x4209c5a, b'\xe8', 5, U32_PACK),
    (0x4209cb0, b'\x48\x8d\x35', 7, 0x7c8413),
    (0x4209cd6, b'\xe8', 5, U32_PACK),
    (0x4209ced, b'\x48\x8d\x35', 7, 0x7c841b),
    (0x4209d13, b'\xe8', 5, I64_PACK),
    (0x448afdc, b'\xe8', 5, JSON_WRITER),
    (0x448ab66, b'\x48\x8d\x35', 7, 0x7d0946),
    (0x448ab75, b'\xe8', 5, KEY_PACK),
    (0x448ab8f, b'\xe8', 5, PACK_WRITER),
    (0x420ab65, b'\x48\x8d\x15', 7, FIELD_NAMES),
    (0x41fe7c9, b'\x48\x8d\x0d', 7, VARIANT_NAMES),
    (0x41fe89c, b'\x48\x8d\x0d', 7, VARIANT_NAMES),
    (0x3f7aabe, b'\x48\x8d\x15', 7, VARIANT_NAMES),
    (0x3fb7bcc, b'\x48\x8d\x15', 7, VARIANT_NAMES),
    (0x25eb59b, b'\x48\x8d\x35', 7, 0x7c841c),
    (0x422922b, b'\x48\x8d\x35', 7, 0x7c841c),
    (0x5b097db, b'\x48\x8d\x35', 7, 0x7c841c),
)
NAME_LISTS = {
    FIELD_NAMES: ('l', 'leverage', 'raw_usd', 'u'),
    VARIANT_NAMES: ('C', 'Cross', 'I', 'Isolated'),
}
KEY_STRINGS = {'I': 0x7c84d3, 'C': 0x7c842c, 'l': 0x7c8413, 'u': 0x7c841b, 'enum Leverage': 0x7c841c,
               'field list': FIELD_NAMES, 'variant list': VARIANT_NAMES}
LEA = re.compile(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]')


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
        if not -(1 << 63) <= value <= (1 << 64):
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
    _exact_int(FIELD_NAMES, "field names", 1 << 64, -(1 << 63))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(I64_JSON, "i64 json", 1 << 64, -(1 << 63))
    _exact_int(I64_PACK, "i64 pack", 1 << 64, -(1 << 63))
    _exact_int(JSON_ITEM, "json item", 1 << 64, -(1 << 63))
    _exact_int(JSON_WRITER, "json writer", 1 << 64, -(1 << 63))
    _exact_int(KEY_JSON, "key json", 1 << 64, -(1 << 63))
    _exact_int(KEY_PACK, "key pack", 1 << 64, -(1 << 63))
    _exact_dict(KEY_STRINGS, "key strings")
    _exact_pinned(KEY_STRINGS, "key strings")
    if type(LEA).__name__ != "Pattern":
        raise ValueError("lea must be an exact pattern")
    _exact_dict(NAME_LISTS, "name lists")
    _exact_pinned(NAME_LISTS, "name lists")
    _exact_path(PACKET, "packet")
    _exact_int(PACK_ITEM, "pack item", 1 << 64, -(1 << 63))
    _exact_int(PACK_WRITER, "pack writer", 1 << 64, -(1 << 63))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")
    _exact_int(U32_FMT, "u32 fmt", 1 << 64, -(1 << 63))
    _exact_int(U32_JSON, "u32 json", 1 << 64, -(1 << 63))
    _exact_int(U32_PACK, "u32 pack", 1 << 64, -(1 << 63))
    _exact_int(VARIANT_JSON, "variant json", 1 << 64, -(1 << 63))
    _exact_int(VARIANT_NAMES, "variant names", 1 << 64, -(1 << 63))

def lea_census(data, fdes, targets):
    _exact_data(data)
    _exact_list(fdes, "fdes")
    for _f in fdes:
        _exact_dict(_f, "fde")
        _exact_int(_f.get("start"), "fde start", 1 << 128, -(1 << 128))
        _exact_int(_f.get("end"), "fde end", 1 << 128, -(1 << 128))
    if type(targets) not in (list, tuple, set, frozenset) and type(targets).__name__ != "dict_values":
        raise ValueError("targets must be an exact container")
    for _t in targets:
        _exact_int(_t, "target", 1 << 128, -(1 << 128))
    base, code = text(data)
    out = {t: [] for t in targets}
    for m in LEA.finditer(code):
        i = m.start()
        if i + 7 > len(code):
            continue
        tgt = base + i + 7 + struct.unpack_from('<i', code, i + 3)[0]
        if tgt in out:
            out[tgt].append(base + i)
    return {t: sorted({hex(frame(fdes, va)) for va in v}) for t, v in out.items()}


def name_list(data, rel, va, count):
    _exact_data(data)
    _exact_dict(rel, "rel")
    for _va, _target in rel.items():
        _exact_int(_va, "relocation address", 1 << 128, -(1 << 128))
        _exact_int(_target, "relocation target", 1 << 128, -(1 << 128))
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(count, "count", 1 << 128, -(1 << 128))
    names = []
    for k in range(count):
        slot = va + 16 * k
        ptr = rel.get(slot)
        length = struct.unpack('<Q', read_va(data, slot + 8, 8))[0]
        if ptr is None:
            raise ValueError(f'name list entry at {slot:#x} changed')
        names.append(read_va(data, ptr, length).decode())
    return tuple(names)


def bind(data, fdes):
    _exact_data(data)
    _exact_list(fdes, "fdes")
    for _f in fdes:
        _exact_dict(_f, "fde")
        _exact_int(_f.get("start"), "fde start", 1 << 128, -(1 << 128))
        _exact_int(_f.get("end"), "fde end", 1 << 128, -(1 << 128))
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    for va, expect in STRINGS.items():
        if read_va(data, va, len(expect)) != expect:
            raise ValueError(f'string at {va:#x} changed')
    rel = relative_relocations(data)
    lists = {va: name_list(data, rel, va, 4) for va in NAME_LISTS}
    if lists != NAME_LISTS:
        raise ValueError('name lists changed')

    callers = {w: [(hex(c), hex(frame(fdes, c))) for c in direct_calls(data, w)]
               for w in (JSON_WRITER, PACK_WRITER)}
    if callers != {JSON_WRITER: [('0x448afdc', hex(JSON_ITEM))], PACK_WRITER: [('0x448ab8f', hex(PACK_ITEM))]}:
        raise ValueError('writer call census changed')
    refs = lea_census(data, fdes, KEY_STRINGS.values())
    census = {name: refs[va] for name, va in KEY_STRINGS.items()}
    writers = [hex(PACK_WRITER), hex(JSON_WRITER)]
    if census['I'] != writers or census['u'] != writers:
        raise ValueError('key reference census changed')
    if census['enum Leverage'] != ['0x25eb590', '0x4229220', '0x5b097d0']:
        raise ValueError('expecting message census changed')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'field': 'p.p value field l (+0x0, from #6224)',
        'callers': {hex(w): [{'call': c, 'function': f} for c, f in v] for w, v in callers.items()},
        'layout': {
            '+0x0': 'u32 tag (cmp dword [rdi], 1)',
            '+0x4': 'u32 (both variants)',
            '+0x8': 'i64 (tag 1 only)',
        },
        'json_writer': {
            'function': hex(JSON_WRITER),
            'tag_1': '{"I": {"l": u32 +0x4 via %s, "u": i64 +0x8 via %s}}' % (hex(U32_JSON), hex(I64_JSON)),
            'other_tag': '{"C": u32 +0x4 via %s}' % hex(U32_FMT),
            'variant_writer': hex(VARIANT_JSON),
        },
        'msgpack_writer': {
            'function': hex(PACK_WRITER),
            'key_writer': hex(KEY_PACK),
            'tag_1': '"I" {"l": u32 +0x4 via %s, "u": +0x8 via %s}' % (hex(U32_PACK), hex(I64_PACK)),
            'other_tag': '"C" u32 +0x4 via %s' % hex(U32_PACK),
        },
        'name_lists': {hex(va): list(v) for va, v in lists.items()},
        'reference_census': census,
        'default_skip': 'tag 0 and payload 0x14 (#6224) = {"C": 20}',
        'gates_changed': False,
    }


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    data = binary.read_bytes()
    _, fdes, _ = fde_extents(data)
    result = bind(data, fdes)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'evidence.json').write_bytes(render(result))
    return result


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print('leverage lists=%s callers=%s' % (result['name_lists'], result['callers']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
