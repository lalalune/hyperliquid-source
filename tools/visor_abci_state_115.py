#!/usr/bin/env python3
"""Bind the node #115 visor_abci_state value and its four writers (35th stage).

Continues the hyperliquid_data packet (open PR #6002), which found that
hyperliquid_data/visor_abci_state.json is written by the wrapper 0x5942b40
(four callers) and by 0x5a39630, both through the value writer 0x50de010.
This tool binds:

1. the JSON serializer 0x51adf60 (only direct caller 0x50de010, which has
   only two direct callers: the wrapper and 0x5a39630): an object with six
   fields in this order, each at a fixed offset of the value:
   hardfork_version +0x10, initial_height +0x18, height +0x20 (one u64
   serializer 0x507d670), scheduled_freeze_height +0x0 (0x509b5b0, 16
   bytes), consensus_time +0x28 and wall_clock_time +0x34 (one 12-byte time
   serializer 0x508f390);
2. how the four wrapper callers fill that value from the engine box:
   hardfork_version = box +0x18, initial_height = box +0x10 (one 16-byte
   load, halves swapped with pshufd 0x4e), height = box +0x28,
   consensus_time = box +0x60 (qword) and +0x68 (dword), wall_clock_time =
   the wall-clock tuple from slot 0x64e0990 (0x1629690);
   scheduled_freeze_height = box +0x10e8 in 0x5443930, 0x59ec200 and
   0x5a07ec0, but box +0x1c58 (the freeze setter's field, #5970) in
   0x5a08720; the byte each step passes to slot 0x64e1220 moves by the same
   0xb70 (+0xb9a in 0x5a07ec0, +0x170a in 0x5a08720);
3. the name slice (visor_abci_state, 16 bytes) and the Location each
   caller passes: node/src/node.rs:659:50 (0x5443930, 0x59ec200) and
   l1/src/abci/engine.rs:316:46 (0x5a07ec0, 0x5a08720).

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import (SHA256, direct_calls, fixed, read_va, relative_relocations,
                                 rip_target)

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-visor-abci-state-115'

WRAPPER = 0x5942b40
VALUE_WRITER = 0x50de010
JSON_SER = 0x51adf60
RMP_SER = 0x51ae110
U64_SER = 0x507d670
OPT_SER = 0x509b5b0
TIME_SER = 0x508f390
CLOCK_SLOT, CLOCK = 0x64e0990, 0x1629690

# (lea rsi site, string va, length, value offset, serializer call site, serializer)
FIELDS = (
    (0x51adfb4, 0x4504e0, 0x10, 0x10, 0x51adfc5, U64_SER, b'hardfork_version'),
    (0x51adfe2, 0x91f96f, 0x0e, 0x18, 0x51adff3, U64_SER, b'initial_height'),
    (0x51ae010, 0x91f97d, 0x06, 0x20, 0x51ae021, U64_SER, b'height'),
    (0x51ae036, 0x91f983, 0x17, 0x00, 0x51ae04a, OPT_SER, b'scheduled_freeze_height'),
    (0x51ae05f, 0x91f99a, 0x0e, 0x28, 0x51ae070, TIME_SER, b'consensus_time'),
    (0x51ae085, 0x91f9a8, 0x0f, 0x34, 0x51ae099, TIME_SER, b'wall_clock_time'),
)
FIELD_OFFSET_INSNS = {
    0x51adfb0: '488d4b10',          # lea rcx, [rbx+0x10]
    0x51adfde: '488d4b18',          # lea rcx, [rbx+0x18]
    0x51ae00c: '488d4b20',          # lea rcx, [rbx+0x20]
    0x51ae047: '4889d9',            # mov rcx, rbx        (+0x0)
    0x51ae05b: '488d4b28',          # lea rcx, [rbx+0x28]
    0x51ae081: '4883c334',          # add rbx, 0x34
}
LENGTH_INSNS = {0x51adfc0: 'ba10000000', 0x51adfee: 'ba0e000000', 0x51ae01c: 'ba06000000',
                0x51ae042: 'ba17000000', 0x51ae06b: 'ba0e000000', 0x51ae091: 'ba0f000000'}
CALLER_FILL = {
    # 0x5443930: box from engine value +0x450, value built at rsp
    0x54439b9: '488b8550040000',         # mov rax, [rbp+0x450]
    0x54439c0: '488b5828',               # mov rbx, [rax+0x28]          (height)
    0x54439e6: 'f30f6f80e8100000',       # movdqu xmm0, [rax+0x10e8]     (freeze)
    0x54439f7: '8b4868',                 # mov ecx, [rax+0x68]
    0x5443a01: '488b4060',               # mov rax, [rax+0x60]
    0x5443a1e: '660f708424800100004e',   # pshufd xmm0, [rsp+0x180], 0x4e
    0x5443a28: '660f7f442410',           # movdqa [rsp+0x10], xmm0
    0x5443a2e: '48895c2420',             # mov [rsp+0x20], rbx
    0x5443a3c: '660f7f0424',             # movdqa [rsp], xmm0
    0x5443a49: '4889442428',             # mov [rsp+0x28], rax
    0x5443a55: '89442430',               # mov [rsp+0x30], eax
    0x5443a61: '4889442434',             # mov [rsp+0x34], rax
    0x5443a6d: '8944243c',               # mov [rsp+0x3c], eax
    0x5443a7f: '4889e6',                 # mov rsi, rsp
    # freeze source and paired byte per caller
    0x59ec2e1: 'f30f6f80e8100000',       # 0x59ec200: [rax+0x10e8]
    0x5a081f4: '0f1080e8100000',         # 0x5a07ec0: [rax+0x10e8]
    0x5a081cb: '0fb6b89a0b0000',         # 0x5a07ec0: byte [rax+0xb9a]
    0x5a08a54: '0f1080581c0000',         # 0x5a08720: [rax+0x1c58]
    0x5a08a2b: '0fb6b80a170000',         # 0x5a08720: byte [rax+0x170a]
}
CALLERS = {
    # caller fn: (wrapper call, lea rdi name site, lea rdx location site, clock call)
    0x5443930: (0x5443a82, 0x5443a71, 0x5443a78, 0x5443a18),
    0x59ec200: (0x59ec380, 0x59ec36d, 0x59ec374, 0x59ec313),
    0x5a07ec0: (0x5a08250, 0x5a0823f, 0x5a08246, 0x5a08218),
    0x5a08720: (0x5a08ab0, 0x5a08a9f, 0x5a08aa6, 0x5a08a78),
}
FREEZE_SOURCE = {0x5443930: '+0x10e8', 0x59ec200: '+0x10e8', 0x5a07ec0: '+0x10e8', 0x5a08720: '+0x1c58'}
NAME = b'visor_abci_state'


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
    _exact_dict(CALLERS, "callers")
    _exact_pinned(CALLERS, "callers")
    _exact_dict(CALLER_FILL, "caller fill")
    _exact_pinned(CALLER_FILL, "caller fill")
    _exact_int(CLOCK, "clock", 1 << 512, -(1 << 512))
    _exact_int(CLOCK_SLOT, "clock slot", 1 << 512, -(1 << 512))
    _exact_tuple(FIELDS, "fields")
    _exact_pinned(FIELDS, "fields")
    _exact_dict(FIELD_OFFSET_INSNS, "field offset insns")
    _exact_pinned(FIELD_OFFSET_INSNS, "field offset insns")
    _exact_dict(FREEZE_SOURCE, "freeze source")
    _exact_pinned(FREEZE_SOURCE, "freeze source")
    _exact_int(JSON_SER, "json ser", 1 << 512, -(1 << 512))
    _exact_dict(LENGTH_INSNS, "length insns")
    _exact_pinned(LENGTH_INSNS, "length insns")
    _exact_bytes(NAME, "name")
    _exact_int(OPT_SER, "opt ser", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_str(RELATIVE, "relative")
    _exact_int(RMP_SER, "rmp ser", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_int(TIME_SER, "time ser", 1 << 512, -(1 << 512))
    _exact_int(U64_SER, "u64 ser", 1 << 512, -(1 << 512))
    _exact_int(VALUE_WRITER, "value writer", 1 << 512, -(1 << 512))
    _exact_int(WRAPPER, "wrapper", 1 << 512, -(1 << 512))

def location(data, rel, va):
    _exact_image_data(data, "data")
    _exact_dict(rel, "rel")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    ptr = rel[va]
    length, line, col = struct.unpack('<QII', read_va(data, va + 8, 16))
    return '%s:%d:%d' % (read_va(data, ptr, length).decode(), line, col)


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_tables()
    for table in (FIELD_OFFSET_INSNS, LENGTH_INSNS, CALLER_FILL):
        for va, expect in table.items():
            fixed(data, va, expect)
    rel = relative_relocations(data)
    if rel.get(CLOCK_SLOT) != CLOCK:
        raise ValueError('clock slot changed')

    fields = []
    for lea, sva, length, offset, call, ser, name in FIELDS:
        if rip_target(data, lea, b'\x48\x8d\x35', 7) != sva or read_va(data, sva, length) != name:
            raise ValueError(f'field name at {lea:#x} changed')
        if rip_target(data, call, b'\xe8', 5) != ser:
            raise ValueError(f'serializer call at {call:#x} changed')
        fields.append({'name': name.decode(), 'offset': hex(offset), 'serializer': hex(ser)})

    callers = {}
    for fn, (call, name_site, loc_site, clock_site) in CALLERS.items():
        if rip_target(data, call, b'\xe8', 5) != WRAPPER:
            raise ValueError(f'wrapper call at {call:#x} changed')
        if rip_target(data, clock_site, b'\xff\x15', 6) != CLOCK_SLOT:
            raise ValueError(f'clock call at {clock_site:#x} changed')
        name_slot = rip_target(data, name_site, b'\x48\x8d\x3d', 7)
        ptr = rel[name_slot]
        n = struct.unpack('<Q', read_va(data, name_slot + 8, 8))[0]
        if read_va(data, ptr, n) != NAME:
            raise ValueError(f'name at {name_site:#x} changed')
        loc_slot = rip_target(data, loc_site, b'\x48\x8d\x15', 7)
        callers[hex(fn)] = {'wrapper_call': hex(call), 'location': location(data, rel, loc_slot),
                            'scheduled_freeze_height_from': 'box ' + FREEZE_SOURCE[fn]}

    census = {hex(t): [hex(v) for v in direct_calls(data, t)]
              for t in (WRAPPER, VALUE_WRITER, JSON_SER, RMP_SER)}
    if census[hex(WRAPPER)] != [hex(CALLERS[k][0]) for k in sorted(CALLERS)]:
        raise ValueError('wrapper census changed')
    if census[hex(JSON_SER)] != ['0x50de1d8'] or census[hex(VALUE_WRITER)] != ['0x5942b6f', '0x5a396ef']:
        raise ValueError('serializer census changed')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'json_serializer': hex(JSON_SER),
        'fields_in_order': fields,
        'fill_from_box': {
            'hardfork_version': 'box +0x18', 'initial_height': 'box +0x10', 'height': 'box +0x28',
            'consensus_time': 'box +0x60 (qword) + box +0x68 (dword)',
            'wall_clock_time': 'slot %s -> %s' % (hex(CLOCK_SLOT), hex(CLOCK)),
        },
        'callers': callers,
        'freeze_and_byte_shift': {'freeze': hex(0x1c58 - 0x10e8), 'slot_0x64e1220_byte': hex(0x170a - 0xb9a)},
        'direct_call_census': census,
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path_or_text(output, "output")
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
    if type(argv) is not list or any(type(_a) is not str for _a in argv):
        raise ValueError("argv must be an exact list of exact text")
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print('fields=%s' % ','.join(f['name'] for f in result['fields_in_order']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
