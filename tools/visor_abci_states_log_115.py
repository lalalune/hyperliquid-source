#!/usr/bin/env python3
"""Bind the node #115 'node save visor_abci_state' periodic task (stage 77b).

Continues #6002/#6004. Stage 34 found that 0x5a39630, reached only through the
relocation at 0x64b8b30, builds a `visor_abci_states` line writer and writes
`hyperliquid_data/visor_abci_state.json`. This tool binds:

1. the spawn: both pollers (0x2aed339 in 0x2aeaef0, 0x2cb8959 in 0x2cb6500)
   box one Arc pointer (8 bytes), and call slot 0x64e1750 -> 0x15d63c0 with
   the 26-byte name `node save visor_abci_state` and the closure vtable
   0x64b8b18 {drop 0x5a5a230, size 8, align 8, call 0x5a39630};
2. the loop body 0x5a39630: a daily writer `visor_abci_states` (17 bytes)
   converted to hourly; then forever: read wrapper 0x5648400 with the name
   `get_visor_state` (15 bytes), path builder 0x5942870 with
   `visor_abci_state`, value writer 0x50de010 (unwrap at node.rs:914:42),
   line writer 0x4e3fe00, then clock_nanosleep(CLOCK_MONOTONIC) for 5 s with
   an EINTR retry;
3. the line writer 0x4e3fe00 serialises its record through 0x50e50b0, whose
   value serializer 0x51addb0 emits the same six field names, in the same
   order and with the same lengths, as the pretty serializer 0x51adf60 used for
   visor_abci_state.json (#6002/#6004);
4. the read wrapper 0x5648400 uses the per-minute counter block at
   runner +0xb50..+0xb68 that #6037 bound in 0x5647720.

The captured binary is not executed. objdump and readelf are not started.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import fixed, read_va, relative_relocations, rip_target, text

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-visor-abci-states-log-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

LOOP = 0x5a39630
VTABLE = 0x64b8b18
READ = 0x5648400
LINE_WRITER = 0x4e3fe00
COMPACT = 0x51addb0
PRETTY = 0x51adf60
STRINGS = {
    0x93b0b6: b'node save visor_abci_state',
    0x93b0d0: b'visor_abci_states',
    0x93b0e1: b'get_visor_state',
    0x4564d0: b'visor_abci_state',
}
FIELDS = ((0x4504e0, 0x10), (0x91f96f, 0x0e), (0x91f97d, 0x06),
          (0x91f983, 0x17), (0x91f99a, 0x0e), (0x91f9a8, 0x0f))
FIELD_NAMES = ('hardfork_version', 'initial_height', 'height',
               'scheduled_freeze_height', 'consensus_time', 'wall_clock_time')
RELOCS = {
    0x64b8b18: 0x5a5a230,   # vtable drop
    0x64b8b30: LOOP,        # vtable call
    0x64e1750: 0x15d63c0,   # spawn slot
    0x64e0f98: 0x1546700,   # daily writer ctor (#5872)
    0x64e0fa0: 0x1546000,   # hourly conversion (#5872)
    0x64b7f70: 0x4564d0,    # &'visor_abci_state'
    0x64e0f88: 0x64ffe50,   # global flush byte (#5878)
}

FIXED = {
    # poller spawn site (0x2aeaef0): box one 8-byte Arc, name length 26
    0x2aed31b: 'bf08000000',            # mov edi, 8          (alloc size)
    0x2aed32f: '488918',                # mov [rax], rbx      (Arc ptr into box)
    0x2aed340: 'be1a000000',            # mov esi, 0x1a       (name length)
    0x2aed345: '4889c2',                # mov rdx, rax        (boxed closure)
    0x2cb8960: 'be1a000000',            # second poller: same name length
    # loop body 0x5a39630
    0x5a39641: '4c8b37',                # mov r14, [rdi]      (Arc ptr from box)
    0x5a39658: 'ba11000000',            # mov edx, 0x11       (len 'visor_abci_states')
    0x5a3967a: '498d4610',              # lea rax, [r14+0x10] (Arc payload)
    0x5a396b0: 'b90f000000',            # mov ecx, 0xf        (len 'get_visor_state')
    0x5a396f4: '4885c0',                # test rax, rax       (value writer Err)
    0x5a39720: '41be05000000',          # mov r14d, 5         (sleep seconds)
    0x5a3975d: 'bf01000000',            # mov edi, 1          (CLOCK_MONOTONIC)
    0x5a39762: '31f6',                  # xor esi, esi        (relative sleep)
    0x5a3976a: 'ffd5',                  # call rbp            (clock_nanosleep)
    0x5a39774: '83f804',                # cmp eax, 4          (EINTR -> retry)
    0x5a397c3: 'be2b000000',            # mov esi, 0x2b       (unwrap message length)
    # read wrapper 0x5648400 vs 0x5647720 (#6037): same counter block
    0x5648442: 'ba01000000',            # mov edx, 1          (blocking mode)
    0x564844c: '498d9d500b0000',        # lea rbx, [r13+0xb50]
    0x5648553: '498985600b0000',        # mov [r13+0xb60], rax (last minute)
    0x56488aa: '49898d680b0000',        # mov [r13+0xb68], rcx (count)
    0x564776c: '498d9d500b0000',        # 0x5647720: lea rbx, [r13+0xb50]
    # line writer 0x4e3fe00: extra flush gate (#5876 shape)
    0x4e3ff75: '4180beaa00000000',      # cmp byte [r14+0xaa], 0
}
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x2aed320, b'\xff\x15', 6, 0x64df480),
    (0x2aed332, b'\x48\x8d\x3d', 7, 0x93b0b6),
    (0x2aed339, b'\x48\x8d\x0d', 7, VTABLE),
    (0x2aed348, b'\xff\x15', 6, 0x64e1750),
    (0x2cb8952, b'\x48\x8d\x3d', 7, 0x93b0b6),
    (0x2cb8959, b'\x48\x8d\x0d', 7, VTABLE),
    (0x2cb8968, b'\xff\x15', 6, 0x64e1750),
    (0x5a39649, b'\x48\x8d\x35', 7, 0x93b0d0),
    (0x5a3965d, b'\xff\x15', 6, 0x64e0f98),
    (0x5a39670, b'\xff\x15', 6, 0x64e0fa0),
    (0x5a3969f, b'\x48\x8b\x2d', 7, 0x64e11e8),
    (0x5a396bd, b'\x48\x8d\x15', 7, 0x93b0e1),
    (0x5a396c4, b'\xe8', 5, READ),
    (0x5a396cc, b'\x48\x8d\x35', 7, 0x64b7f70),
    (0x5a396d3, b'\xe8', 5, 0x5942870),
    (0x5a396e8, b'\x48\x8d\x0d', 7, 0x64b8b38),
    (0x5a396ef, b'\xe8', 5, 0x50de010),
    (0x5a3971b, b'\xe8', 5, LINE_WRITER),
    (0x5a397a9, b'\x48\x8d\x3d', 7, 0x9382bc),
    (0x5648447, b'\xe8', 5, 0x4e47060),
    (0x564885e, b'\xe8', 5, 0x51eaff0),
    (0x5647767, b'\xe8', 5, 0x4e46b50),
    (0x4e3ff5c, b'\xe8', 5, 0x50e50b0),
    (0x4e3ff7f, b'\x48\x8b\x05', 7, 0x64e0f88),
    (0x50e5151, b'\xe8', 5, COMPACT),
)
LOCATION = (0x64b8b38, b'node/src/node.rs', 914, 42)
SLEEP_LOCATION = (0x64c3bc8, 581, 17)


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
    _exact_int(COMPACT, "compact", 1 << 512, -(1 << 512))
    _exact_tuple(FIELDS, "fields")
    _exact_pinned(FIELDS, "fields")
    _exact_tuple(FIELD_NAMES, "field names")
    _exact_pinned(FIELD_NAMES, "field names")
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(LINE_WRITER, "line writer", 1 << 512, -(1 << 512))
    _exact_tuple(LOCATION, "location")
    _exact_pinned(LOCATION, "location")
    _exact_int(LOOP, "loop", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_int(PRETTY, "pretty", 1 << 512, -(1 << 512))
    _exact_int(READ, "read", 1 << 512, -(1 << 512))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCS, "relocs")
    _exact_pinned(RELOCS, "relocs")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_tuple(SLEEP_LOCATION, "sleep location")
    _exact_pinned(SLEEP_LOCATION, "sleep location")
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")
    _exact_int(VTABLE, "vtable", 1 << 512, -(1 << 512))

def glob_dat_symbol(data, slot):
    _exact_image_data(data, "data")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    from elf_index import sections
    secs = sections(data)
    dynsym = next(s for s in secs if s['name'] == '.dynsym')
    dynstr = next(s for s in secs if s['name'] == '.dynstr')
    for sec in secs:
        if sec['type'] != 4:
            continue
        for va, info, _ in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
            if va == slot and info & 0xffffffff == 6:
                name_off = struct.unpack_from('<I', data, dynsym['offset'] + (info >> 32) * 24)[0]
                end = data.index(b'\0', dynstr['offset'] + name_off)
                return data[dynstr['offset'] + name_off:end].decode()
    return None


def field_table(data, start, span=0x1b0):
    """(string va, length) pairs: lea rsi,[rip+x] then mov edx,len within 16 bytes."""
    _exact_image_data(data, "data")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(span, "span", 1 << 512, -(1 << 512))
    code = read_va(data, start, span)
    out = []
    for m in re.finditer(rb'\x48\x8d\x35', code):
        i = m.start()
        target = start + i + 7 + struct.unpack_from('<i', code, i + 3)[0]
        window = code[i + 7:i + 23]
        k = window.find(b'\xba')
        if k >= 0 and k + 5 <= len(window):
            out.append((target, struct.unpack_from('<I', window, k + 1)[0]))
    return out


def census(data, calls, leas):
    """One pass over .text: direct calls to `calls` and RIP-relative lea to `leas`."""
    _exact_image_data(data, "data")
    if type(calls) not in (list, tuple, set, frozenset):
        raise ValueError("calls must be an exact container")
    if type(leas) not in (list, tuple, set, frozenset):
        raise ValueError("leas must be an exact container")
    base, code = text(data)
    found = {t: [] for t in list(calls) + list(leas)}
    for m in re.finditer(rb'\xe8', code):
        i = m.start()
        if i + 5 <= len(code):
            t = base + i + 5 + struct.unpack_from('<i', code, i + 1)[0]
            if t in calls:
                found[t].append(base + i)
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', code):
        i = m.start()
        if i + 7 <= len(code):
            t = base + i + 7 + struct.unpack_from('<i', code, i + 3)[0]
            if t in leas:
                found[t].append(base + i)
    return found


def location(data, va, rel):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_dict(rel, "rel")
    ptr = rel.get(va)
    length, line, col = struct.unpack('<QII', read_va(data, va + 8, 16))
    return read_va(data, ptr, length), line, col


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in RELOCS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    vt = struct.unpack('<QQQ', read_va(data, VTABLE + 8, 24))
    if vt[:2] != (8, 8):
        raise ValueError('closure vtable size/align changed')
    for va, s in STRINGS.items():
        if read_va(data, va, len(s)) != s:
            raise ValueError(f'string at {va:#x} changed')
    if glob_dat_symbol(data, 0x64e11e8) != 'clock_nanosleep':
        raise ValueError('sleep slot symbol changed')
    loc = location(data, LOCATION[0], rel)
    if loc != LOCATION[1:]:
        raise ValueError('value writer Location changed')
    if location(data, SLEEP_LOCATION[0], rel)[1:] != SLEEP_LOCATION[1:]:
        raise ValueError('sleep Location changed')
    compact, pretty = field_table(data, COMPACT), field_table(data, PRETTY)
    if compact[:6] != list(FIELDS) or pretty[:6] != list(FIELDS):
        raise ValueError('visor state field table changed')
    names = [read_va(data, va, n).decode() for va, n in FIELDS]
    if names != list(FIELD_NAMES):
        raise ValueError('visor state field names changed')

    found = census(data, calls=(LOOP, READ, LINE_WRITER, COMPACT), leas=(VTABLE, 0x93b0b6))
    starts = {f['start']: f['end'] for f in fdes}
    for fn in (LOOP, READ, 0x5647720, LINE_WRITER, 0x50e50b0):
        if fn not in starts:
            raise ValueError(f'{fn:#x} has no FDE')
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'spawn': {
            'vtable': hex(VTABLE),
            'vtable_entries': {'drop': hex(rel[VTABLE]), 'size': vt[0], 'align': vt[1], 'call': hex(rel[0x64b8b30])},
            'vtable_lea_sites': [hex(v) for v in found[VTABLE]],
            'name': STRINGS[0x93b0b6].decode(),
            'name_lea_sites': [hex(v) for v in found[0x93b0b6]],
            'spawner': 'slot 0x64e1750 -> %s (as #6011)' % hex(rel[0x64e1750]),
            'closure': 'one boxed 8-byte Arc pointer; body uses Arc payload +0x10',
        },
        'loop': {
            'fn': hex(LOOP),
            'fde_size': hex(starts[LOOP] - LOOP),
            'direct_calls_to_loop': len(found[LOOP]),
            'writer': '%s daily (slot 0x64e0f98) -> hourly (slot 0x64e0fa0)' % STRINGS[0x93b0d0].decode(),
            'per_tick': [
                'read %s(payload, %r)' % (hex(READ), STRINGS[0x93b0e1].decode()),
                'path 0x5942870(%r) -> value writer 0x50de010, unwrap at %s:%d:%d' % (
                    STRINGS[0x4564d0].decode(), loc[0].decode(), loc[1], loc[2]),
                'line writer %s(hourly writer, value)' % hex(LINE_WRITER),
                'clock_nanosleep(CLOCK_MONOTONIC, relative, 5 s); EINTR retries the remainder; '
                'other errors panic at std thread/unix.rs:%d:%d' % SLEEP_LOCATION[1:],
            ],
            'interval_seconds': 5,
        },
        'line_writer': {
            'fn': hex(LINE_WRITER),
            'record_serializer': '0x50e50b0 -> value serializer %s' % hex(COMPACT),
            'extra_flush': 'writer +0xaa and global byte 0x64ffe50 (as #5876)',
            'callers_of_line_writer': len(found[LINE_WRITER]),
            'callers_of_compact_serializer': len(found[COMPACT]),
        },
        'visor_state_fields': names,
        'fields_match_pretty_serializer': hex(PRETTY),
        'read_wrapper': {
            'fn': hex(READ),
            'direct_calls': len(found[READ]),
            'blocking_body': '0x4e47060 (edx = 1)',
            'counter_block': 'runner +0xb50 lock, +0xb60 last minute, +0xb68 count; '
                             'record via 0x51eaff0 (same block as 0x5647720, #6037)',
        },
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
    print('vtable sites=%s interval=%ss' % (result['spawn']['vtable_lea_sites'], result['loop']['interval_seconds']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
