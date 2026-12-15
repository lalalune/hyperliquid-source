#!/usr/bin/env python3
"""Bind who sends into the node #115 'slow abci block' handle (41st stage).

The 40th stage found that both pollers call 0x5a6cbc0 (slot 0x64e7458),
which builds a 'slow abci block' handle and starts the 'node slow
abci_state driver' thread. This tool binds:

1. the handle 0x5a6cbc0 returns at [rdi]: +0x0 a channel Arc allocated
   0x200 bytes with alignment 2^7, +0x8 a {1, 1, 0} counter Arc, +0x10/+0x18
   the name 'slow abci block' (15 bytes), +0x20 the number 5000;
2. both pollers keep it at state +0xaf0..+0xb18 and move those 0x28 bytes
   into the 0x718-byte 'node handle client blocks' task (vtable 0x64471a0),
   whose body 0x2a92960 passes &handle (closure +0x6e0) as rcx to
   0x5a6e1e0 through slot 0x64e71d0;
3. the one send into the handle's channel: 0x5a6e1e0 holds the channel at
   [rsp+0x110] and chan+0x80 at [rsp+0x398]; at 0x5a6fd83 it increments
   counter +0x10, takes a permit on the word at chan+0x1c0 (bit 0 = closed,
   +2 per message, -2 = overflow path), pushes through 0x581a2d0 on
   chan+0x80 (the only direct call of 0x581a2d0) and wakes the receiver
   through the word at chan+0x110; on a closed channel it drops the message
   and decrements the counter. Nothing in this path compares against 5000;
4. the observer groups built by 0x51c9cb0 (slot 0x64ebbc8, #5872): the
   sender passes 'node_fast' and 0.35, the driver 'node_slow' and 0.5;
5. the driver's own send on a second channel (closure +0x28, counter
   closure +0x30) with the same permit shape, through 0x581a4f0.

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
from freeze_snapshot_115 import (RELATIVE, SHA256, TARGET, direct_calls, fixed, read_va,
                                 relative_relocations, rip_target, text)

PACKET = ROOT / 'research/work-items/RE-008-slow-abci-block-sender-115'

BUILDER, SENDER, TASK_BODY, DRIVER, GROUPS = 0x5a6cbc0, 0x5a6e1e0, 0x2a92960, 0x5a34440, 0x51c9cb0
PUSH, DRIVER_PUSH = 0x581a2d0, 0x581a4f0
SLOTS = {0x64e7458: BUILDER, 0x64e71d0: SENDER, 0x64ebbc8: GROUPS,
         0x64471b8: TASK_BODY}
STRINGS = {
    0x93afd9: b'slow abci block',
    0x605bc9: b'node handle client blocks',
    0x60f021: b'node handle client blocks',
    0x93b10e: b'node_fast',
    0x93b003: b'node_slow',
    0x44cbea: b'\xc0\x0f_block_duration',
    0x430c15: b'\xc0\x12_backlog_from_node',
    0x440603: b'\xc0\x16_begin_block_to_commit',
    0x442559: b'\xc0\x0c_block_times',
}
F64 = {0x458f50: 0.35, 0x459490: 0.5}

FIXED = {
    # builder 0x5a6cbc0: channel allocation and the returned handle
    0x5a6ccca: 'bf00020000',            # mov edi, 0x200
    0x5a6cccf: 'be07000000',            # mov esi, 7 (alignment 2^7)
    0x5a6cd5f: '48c74424580f000000',    # mov qword [rsp+0x58], 15 (name length)
    0x5a6cd68: '48c744246088130000',    # mov qword [rsp+0x60], 5000
    0x5a6ce72: '49894520',              # mov [r13+0x20], rax (5000)
    0x5a6ce80: '410f114d10',            # movups [r13+0x10], xmm1 (name)
    0x5a6ce85: '410f114500',            # movups [r13+0x0], xmm0 (channel, counter)
    # poller 0x2aeaef0: handle at state +0xaf0, moved into the task closure
    0x2aecf7e: '4c8da3f00a0000',        # lea r12, [rbx+0xaf0] (rdi of the builder)
    0x2aee2dd: 'f30f6f83f00a0000',      # movdqu xmm0, [rbx+0xaf0]
    0x2aee2e5: 'f30f6f8b000b0000',      # movdqu xmm1, [rbx+0xb00]
    0x2aee2ff: '488b83100b0000',        # mov rax, [rbx+0xb10]
    0x2aee31d: 'bf18070000',            # mov edi, 0x718 (closure size)
    0x2aee358: 'be19000000',            # mov esi, 25 (name length)
    # poller 0x2cb6500: the same move
    0x2cb980d: 'f30f6f83f00a0000',
    0x2cb9815: 'f30f6f8b000b0000',
    0x2cb982f: '488b83100b0000',
    0x2cb9888: 'be19000000',
    # task body 0x2a92960
    0x2a92994: '0f1087e0060000',        # movups xmm0, [rdi+0x6e0] (handle)
    0x2a929b7: '4889e1',                # mov rcx, rsp (&handle copy)
    # sender 0x5a6e1e0
    0x5a6e1f4: '4989cd',                # mov r13, rcx
    0x5a6e293: '498b5d00',              # mov rbx, [r13+0x0] (channel)
    0x5a6e297: '498b4508',              # mov rax, [r13+0x8] (counter)
    0x5a6e2a3: '488d8380000000',        # lea rax, [rbx+0x80]
    0x5a6e2eb: '48899c2410010000',      # mov [rsp+0x110], rbx
    0x5a6fd83: '488b842410020000',      # mov rax, [rsp+0x210] (counter)
    0x5a6fd8b: 'f048ff4010',            # lock inc qword [rax+0x10]
    0x5a6fd90: '488b86c0010000',        # mov rax, [rsi+0x1c0]
    0x5a6fda0: 'a801',                  # test al, 1 (closed)
    0x5a6fda8: '4883f8fe',              # cmp rax, -2 (overflow)
    0x5a6fdb2: '488d5002',              # lea rdx, [rax+2]
    0x5a6fdb6: 'f0480fb196c0010000',    # lock cmpxchg [rsi+0x1c0], rdx
    0x5a6fe12: '488bbc2498030000',      # mov rdi, [rsp+0x398] (chan+0x80)
    0x5a6fe43: '4883c902',              # or rcx, 2
    0x5a6fe47: 'f0480fb18a10010000',    # lock cmpxchg [rdx+0x110], rcx (wake)
    0x5a6ff16: '488b842410020000',      # mov rax, [rsp+0x210]
    0x5a6ff1e: 'f048ff4810',            # lock dec qword [rax+0x10] (closed: drop)
    # driver 0x5a34440: its own send on closure +0x28 / +0x30
    0x5a34554: '488b4830',              # mov rcx, [rax+0x30] (counter)
    0x5a34558: 'f048ff4110',            # lock inc qword [rcx+0x10]
    0x5a3455d: '488b5828',              # mov rbx, [rax+0x28] (channel)
    0x5a34561: '488b83c0010000',        # mov rax, [rbx+0x1c0]
    0x5a3457e: '488d5002',              # lea rdx, [rax+2]
    0x5a3458d: '488dbb80000000',        # lea rdi, [rbx+0x80]
    0x5a345f3: 'f048ff4910',            # lock dec qword [rcx+0x10]
}
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x5a6cd53, b'\x48\x8d\x0d', 7, 0x93afd9),
    (0x2aed2f5, b'\xff\x15', 6, 0x64e7458),
    (0x2aee34a, b'\x48\x8d\x3d', 7, 0x605bc9),
    (0x2aee351, b'\x48\x8d\x0d', 7, 0x64471a0),
    (0x2aee360, b'\xff\x15', 6, 0x64e1750),
    (0x2cb987a, b'\x48\x8d\x3d', 7, 0x60f021),
    (0x2cb9881, b'\x48\x8d\x0d', 7, 0x64471a0),
    (0x2a929ba, b'\xff\x15', 6, 0x64e71d0),
    (0x5a6e20e, b'\x48\x8d\x35', 7, 0x93b10e),
    (0x5a6e21d, b'\xf2\x0f\x10\x05', 8, 0x458f50),
    (0x5a6e22a, b'\xff\x15', 6, 0x64ebbc8),
    (0x5a6fe24, b'\xe8', 5, PUSH),
    (0x5a3466e, b'\x48\x8d\x35', 7, 0x93b003),
    (0x5a3467d, b'\xf2\x0f\x10\x05', 8, 0x459490),
    (0x5a3468a, b'\xff\x15', 6, 0x64ebbc8),
    (0x5a3459c, b'\xe8', 5, DRIVER_PUSH),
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
    _exact_int(BUILDER, "builder", 1 << 512, -(1 << 512))
    _exact_int(DRIVER, "driver", 1 << 512, -(1 << 512))
    _exact_int(DRIVER_PUSH, "driver push", 1 << 512, -(1 << 512))
    _exact_dict(F64, "f64")
    _exact_pinned(F64, "f64", allow_float=True)
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(GROUPS, "groups", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_int(PUSH, "push", 1 << 512, -(1 << 512))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_int(SENDER, "sender", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")
    _exact_int(TASK_BODY, "task body", 1 << 512, -(1 << 512))

def slot_calls(data, slot):
    _exact_image_data(data, "data")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    base, code = text(data)
    return [base + m.start() for m in re.finditer(rb'\xff\x15', code)
            if m.start() + 6 <= len(code) and base + m.start() + 6 + struct.unpack_from('<i', code, m.start() + 2)[0] == slot]


def extent(fdes, va):
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    for f in fdes:
        if f['start'] <= va < f['end']:
            return f['start'], f['end']
    raise ValueError(f'{va:#x} has no FDE')


def r13_disp8_reads(data, lo, hi, disp):
    """mov r64, [r13+disp8] (REX.WB 49/4d 8b, mod=01, rm=101) inside [lo, hi)."""
    _exact_image_data(data, "data")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    _exact_int(disp, "disp", 1 << 512, -(1 << 512))
    code = read_va(data, lo, hi - lo)
    out = []
    for m in re.finditer(rb'[\x49\x4d]\x8b', code):
        i = m.start()
        if i + 4 <= len(code) and code[i + 2] & 0xc7 == 0x45 and code[i + 3] == disp:
            out.append(lo + i)
    return out


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in SLOTS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    for va, raw in STRINGS.items():
        if read_va(data, va, len(raw)) != raw:
            raise ValueError(f'string at {va:#x} changed')
    for va, value in F64.items():
        if struct.unpack('<d', read_va(data, va, 8))[0] != value:
            raise ValueError(f'constant at {va:#x} changed')

    push_calls = direct_calls(data, PUSH)
    if push_calls != [0x5a6fe24]:
        raise ValueError('push census changed')
    builder_calls = slot_calls(data, 0x64e7458)
    sender_calls = slot_calls(data, 0x64e71d0)
    group_calls = slot_calls(data, 0x64ebbc8)
    if builder_calls != [0x2aed2f5, 0x2cb8915] or sender_calls != [0x2a92960 + 0x5a] \
            or group_calls != [0x5a3468a, 0x5a6e22a]:
        raise ValueError('slot census changed')
    sender = extent(fdes, SENDER)
    capacity_reads = r13_disp8_reads(data, sender[0], sender[1], 0x20)
    if capacity_reads:
        raise ValueError('sender now reads handle +0x20')
    if read_va(data, sender[0], sender[1] - sender[0]).find(struct.pack('<I', 5000)) != -1:
        raise ValueError('sender now holds the immediate 5000')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'handle': {
            'builder': hex(BUILDER) + ' (slot 0x64e7458), called at ' + ', '.join(hex(v) for v in builder_calls),
            '+0x0': 'channel Arc: allocation 0x200 bytes, alignment 2^7 (0x5a6ccca, 0x5a6cccf)',
            '+0x8': 'counter Arc {1, 1, 0}; +0x10 counts queued messages',
            '+0x10': 'name %r (0x93afd9, 15 bytes)' % STRINGS[0x93afd9].decode(),
            '+0x20': '5000 (0x5a6cd68 -> 0x5a6ce72)',
        },
        'pollers': {
            'state_offset': '+0xaf0..+0xb18 (lea r12, [rbx+0xaf0] at 0x2aecf7e is the builder rdi)',
            'move': '0x28 bytes into a 0x718-byte closure at +0x6e0 (0x2aee2dd..0x2aee306; 0x2cb980d..0x2cb982f)',
            'task': '%r, vtable 0x64471a0 (+0x18 -> %s), spawned through slot 0x64e1750'
                    % (STRINGS[0x605bc9].decode(), hex(TASK_BODY)),
            'task_body': hex(TASK_BODY) + ': rcx = &handle copy, call slot 0x64e71d0 -> ' + hex(SENDER),
        },
        'send': {
            'function': hex(SENDER) + ' %s..%s' % tuple(hex(v) for v in sender),
            'site': '0x5a6fd83..0x5a6fe24 (reached from two paths)',
            'steps': [
                'counter +0x10 += 1 (0x5a6fd8b)',
                'permit word chan+0x1c0: bit 0 set -> closed path; value -2 -> overflow path; else cmpxchg +2',
                'push 0x581a2d0(rdi = chan+0x80, rsi = message) — the only direct call of 0x581a2d0',
                'wake: or 2 into chan+0x110, then call the stored waker at chan+0x100/+0x108',
                'closed: drop the message, counter +0x10 -= 1 (0x5a6ff1e)',
            ],
            'capacity_check': 'none: no [r13+0x20] read and no immediate 5000 in the sender',
            'message': 'Vec of 0x28-byte elements (cap, ptr, len) followed by 0x40 bytes, at [rsp+0x60]',
        },
        'observer_groups': {
            'builder': hex(GROUPS) + ' (slot 0x64ebbc8; #5872): {name}_block_duration, {name}_backlog_from_node, '
                                     '{name}_begin_block_to_commit, writer {name}_block_times',
            'sender': "'node_fast', 0.35 (0x5a6e22a)",
            'driver': "'node_slow', 0.5 (0x5a3468a)",
        },
        'driver_send': '0x5a34554..0x5a3459c: closure +0x30 counter, +0x28 channel, same permit shape, push 0x581a4f0',
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path_or_text(binary, "binary")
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
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print('slow abci block: one send site 0x5a6fd83, push 0x581a2d0 x1')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
