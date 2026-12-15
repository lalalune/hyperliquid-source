#!/usr/bin/env python3
"""Bind where the node #115 slow abci runner goes and the thread that drives it (40th stage).

Continues #6010, which found that 0x5a6bfb0 builds a fast runner (0x567bd50)
and a slow runner (slot 0x64ebc98 -> 0x5649680, name node_slow_abci_engine).
This tool binds:

1. 0x5a6bfb0 returns both runners as Arcs: rax = the fast runner Arc (0xb38
   allocation kept in r14 since 0x5a6c300), rdx = the slow runner Arc (a 0xb80
   allocation holding {1, 1, 0xb70-byte runner});
2. both pollers keep rdx after the slot 0x64e7440 call (0x2aec3ef, 0x2cb7a0f);
3. both pollers later call slot 0x64e7458 -> 0x5a6cbc0 (0x2aed2f5, 0x2cb8915),
   which calls slot 0x64ebca0 -> 0x5649df0 on its rsi+0x10, builds a
   'slow abci block' handle with 0x1388 (5000), boxes a 0xb8-byte closure and
   passes it to slot 0x64e1750 -> 0x15d63c0 with the name
   'node slow abci_state driver' and vtable 0x64b8a00 (drop 0x5a579d0, size
   0xb8, align 8, call 0x5a34440);
4. the closure body 0x5a34440: 'get' through 0x4f19fa0 on [ctx+0xa0]+0x140;
   [[ctx+0x78]+0xb58]+0x80 (slow runner +0xb48, the pool) to 0x59edc50;
   'spawn_slow_abci_driver_apply_block' through 0x4e47900 with edx = 1;
   'spawn_slow_abci_driver_write_greeting' through 0x4f18bd0 with edx = 0 on
   [ctx+0xa8]+0x140. 0x4f19fa0 and 0x4f18bd0 reference base/src/lock_id.rs;
   0x4e47900 references 'asked to exit when not entered';
5. the two constant blocks: 0x5649680 stores {0, 60000, 525600, 0} at slow
   runner +0xb20..+0xb38 and +0xb50..+0xb68; the same 60000 / 525600 pair is
   stored by 0x434b950 at +0x3a0 / +0x3a8. The 32-bit value 525600 occurs
   three times in .text.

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
from freeze_snapshot_115 import (SHA256, RELATIVE, TARGET, direct_calls, fixed, frame, read_va,
                                 relative_relocations, rip_target, text)

PACKET = ROOT / 'research/work-items/RE-008-slow-abci-runner-poll-115'

FIXED = {
    # 0x5a6bfb0 tail: wrap the slow runner in a {1, 1, runner} Arc, return both Arcs
    0x5a6c2ec: 'bf380b0000',          # mov edi, 0xb38   (fast runner Arc)
    0x5a6c300: '4989c6',              # mov r14, rax
    0x5a6c647: 'ba700b0000',          # mov edx, 0xb70   (slow runner bytes)
    0x5a6c655: 'bf800b0000',          # mov edi, 0xb80   (slow runner Arc)
    0x5a6c665: '4989c7',              # mov r15, rax
    0x5a6c670: 'ba800b0000',          # mov edx, 0xb80
    0x5a6c67e: '4c89f0',              # mov rax, r14     (fast Arc)
    0x5a6c681: '4c89fa',              # mov rdx, r15     (slow Arc)
    # pollers keep both halves of the pair
    0x2aec3f5: '4989c6',              # mov r14, rax
    0x2aec400: '4889942430010000',    # mov [rsp+0x130], rdx
    0x2cb7a15: '4989c6',
    0x2cb7a20: '4889942430010000',
    # 0x5a6cbc0: slow driver start
    0x5a6cbf8: '488d7e10',            # lea rdi, [rsi+0x10]
    0x5a6cc02: '89c3',                # mov ebx, eax
    0x5a6cc04: 'bf200b0000',          # mov edi, 0xb20
    0x5a6cd5f: '48c74424580f000000',  # mov qword [rsp+0x58], 15   (len 'slow abci block')
    0x5a6cd68: '48c744246088130000',  # mov qword [rsp+0x60], 5000
    0x5a6ce10: '889c2430010000',      # mov [rsp+0x130], bl
    0x5a6ce24: 'bfb8000000',          # mov edi, 0xb8    (closure box)
    0x5a6ce43: 'bab8000000',          # mov edx, 0xb8
    0x5a6ce5f: 'be1b000000',          # mov esi, 27      (len thread name)
    0x5a6ce64: '4889da',              # mov rdx, rbx     (boxed closure)
    # 0x5a34440: closure body
    0x5a34dd1: '488bb0a0000000',      # mov rsi, [rax+0xa0]
    0x5a34de8: '48c744245003000000',  # len 'get'
    0x5a34dfa: '4881c640010000',      # add rsi, 0x140
    0x5a34e22: '488b4378',            # mov rax, [rbx+0x78]
    0x5a34e26: '488bb0580b0000',      # mov rsi, [rax+0xb58]  (slow runner +0xb48)
    0x5a34e2d: '4883ee80',            # sub rsi, -0x80
    0x5a34e83: '48c78424f000000022000000',  # len 34
    0x5a34f08: 'ba01000000',          # mov edx, 1
    0x5a34f2f: '488bb8a8000000',      # mov rdi, [rax+0xa8]
    0x5a34f74: '48c78424f800000025000000',  # len 37
    0x5a34f8c: '4881c740010000',      # add rdi, 0x140
    0x5a34faa: '31d2',                # xor edx, edx
    # 0x5649680: the two constant blocks and the pool slot
    0x5649c35: '49c786200b000000000000',  # [r14+0xb20] = 0
    0x5649c40: '49c786280b000060ea0000',  # [r14+0xb28] = 60000
    0x5649c4b: '49c786300b000020050800',  # [r14+0xb30] = 525600
    0x5649c61: '410f9586400b0000',        # setne [r14+0xb40]
    0x5649c6e: '498986480b0000',          # [r14+0xb48] = pool
    0x5649c80: '49c786580b000060ea0000',  # [r14+0xb58] = 60000
    0x5649c8b: '49c786600b000020050800',  # [r14+0xb60] = 525600
    # 0x434b950: the same pair in another struct
    0x434b97e: '48c787a003000060ea0000',  # [rdi+0x3a0] = 60000
    0x434b989: '48c787a803000020050800',  # [rdi+0x3a8] = 525600
}
REFERENCES = (
    (0x2aec3ef, b'\xff\x15', 6, 0x64e7440),
    (0x2cb7a0f, b'\xff\x15', 6, 0x64e7440),
    (0x2aed2f5, b'\xff\x15', 6, 0x64e7458),
    (0x2cb8915, b'\xff\x15', 6, 0x64e7458),
    (0x5a6cbfc, b'\xff\x15', 6, 0x64ebca0),
    (0x5a6cd53, b'\x48\x8d\x0d', 7, 0x93afd9),
    (0x5a6ce51, b'\x48\x8d\x3d', 7, 0x93afe8),
    (0x5a6ce58, b'\x48\x8d\x0d', 7, 0x64b8a00),
    (0x5a6ce67, b'\xff\x15', 6, 0x64e1750),
    (0x5a34ddc, b'\x48\x8d\x05', 7, 0x93b00c),
    (0x5a34e18, b'\xe8', 5, 0x4f19fa0),
    (0x5a34e49, b'\xe8', 5, 0x59edc50),
    (0x5a34e74, b'\x48\x8d\x0d', 7, 0x93b00f),
    (0x5a34f0d, b'\xe8', 5, 0x4e47900),
    (0x5a34f65, b'\x48\x8d\x0d', 7, 0x93b031),
    (0x5a34fb3, b'\xe8', 5, 0x4f18bd0),
)
RELOCS = {0x64e7440: 0x5a6bfb0, 0x64e7458: 0x5a6cbc0, 0x64ebca0: 0x5649df0, 0x64e1750: 0x15d63c0,
          0x64b8a00: 0x5a579d0, 0x64b8a18: 0x5a34440}
STRINGS = {0x93afd9: b'slow abci block', 0x93afe8: b'node slow abci_state driver', 0x93b00c: b'get',
           0x93b00f: b'spawn_slow_abci_driver_apply_block',
           0x93b031: b'spawn_slow_abci_driver_write_greeting'}
STRING_REFS = (  # (instruction, prefix, frame, expected string start)
    (0x4f1a239, b'\x48\x8d\x05', 0x4f19fa0, b'base/src/lock_id.rs'),
    (0x4f18e33, b'\x48\x8d\x05', 0x4f18bd0, b'base/src/lock_id.rs'),
    (0x4e47c0e, b'\x48\x8d\x3d', 0x4e47900, b'asked to exit when not entered'),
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
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_path(PACKET, "packet")
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCS, "relocs")
    _exact_pinned(RELOCS, "relocs")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_tuple(STRING_REFS, "string refs")
    _exact_pinned(STRING_REFS, "string refs")
    _exact_path(TARGET, "target")

def slot_calls(data, slot):
    _exact_image_data(data, "data")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    base, code = text(data)
    return [base + m.start() for m in re.finditer(rb'\xff\x15', code)
            if m.start() + 6 <= len(code) and base + m.start() + 6 + struct.unpack_from('<i', code, m.start() + 2)[0] == slot]


def imm32_sites(data, value):
    _exact_image_data(data, "data")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    base, code = text(data)
    return [base + m.start() for m in re.finditer(re.escape(struct.pack('<I', value)), code)]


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
    for slot, target in RELOCS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    size, align = struct.unpack('<QQ', read_va(data, 0x64b8a08, 16))
    if (size, align) != (0xb8, 8):
        raise ValueError('closure vtable layout changed')
    for va, text_ in STRINGS.items():
        if read_va(data, va, len(text_)) != text_:
            raise ValueError(f'string at {va:#x} changed')
    for va, prefix, fn, start in STRING_REFS:
        if frame(fdes, va) != fn or read_va(data, rip_target(data, va, prefix, 7), len(start)) != start:
            raise ValueError(f'string reference at {va:#x} changed')
    for va in (0x2aec3ef, 0x2aed2f5):
        if frame(fdes, va) != 0x2aeaef0:
            raise ValueError('poller frame changed')
    for va in (0x2cb7a0f, 0x2cb8915):
        if frame(fdes, va) != 0x2cb6500:
            raise ValueError('poller frame changed')

    start_calls = slot_calls(data, 0x64e7458)
    pair_calls = slot_calls(data, 0x64e7440)
    sites_525600 = imm32_sites(data, 525600)
    if start_calls != [0x2aed2f5, 0x2cb8915] or pair_calls != [0x2aec3ef, 0x2cb7a0f]:
        raise ValueError('slot call census changed')
    if direct_calls(data, 0x5a6cbc0) or direct_calls(data, 0x5a34440):
        raise ValueError('direct call census changed')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'runner_pair': {
            'builder': '0x5a6bfb0',
            'returns': 'rax = fast runner Arc (0xb38 allocation, r14 since 0x5a6c300); '
                       'rdx = slow runner Arc (0xb80 allocation = {1, 1, 0xb70-byte runner})',
            'slot_0x64e7440_calls': [hex(v) for v in pair_calls],
            'pollers_keep_rdx': '[rsp+0x130] at 0x2aec400 and 0x2cb7a20',
        },
        'slow_driver_start': {
            'fn': '0x5a6cbc0',
            'slot_0x64e7458_calls': [hex(v) for v in start_calls],
            'direct_calls': 0,
            'reads': 'slot 0x64ebca0 -> 0x5649df0 on rsi+0x10, result byte kept in ebx',
            'handle': "'slow abci block' (15 bytes) with 0x1388 (5000); 0xb20-byte allocation",
            'spawn': "slot 0x64e1750 -> 0x15d63c0, name 'node slow abci_state driver' (27 bytes), "
                     'boxed 0xb8-byte closure, vtable 0x64b8a00',
            'vtable': {'drop': '0x5a579d0', 'size': '0xb8', 'align': 8, 'call': '0x5a34440'},
        },
        'driver_body': {
            'fn': '0x5a34440',
            'read_lock': "'get' (3 bytes) through 0x4f19fa0 on [ctx+0xa0]+0x140",
            'pool': '[[ctx+0x78]+0xb58]+0x80 (slow runner +0xb48) to 0x59edc50',
            'apply_block': "'spawn_slow_abci_driver_apply_block' (34 bytes) through 0x4e47900, edx = 1",
            'write_greeting': "'spawn_slow_abci_driver_write_greeting' (37 bytes) through 0x4f18bd0, "
                              'edx = 0, on [ctx+0xa8]+0x140',
            'helper_strings': {'0x4f19fa0': 'base/src/lock_id.rs', '0x4f18bd0': 'base/src/lock_id.rs',
                               '0x4e47900': 'asked to exit when not entered'},
        },
        'constant_blocks': {
            'slow_runner': {'+0xb20': 0, '+0xb28': 60000, '+0xb30': 525600, '+0xb38': 0,
                            '+0xb50': 0, '+0xb58': 60000, '+0xb60': 525600, '+0xb68': 0},
            'same_pair_elsewhere': '0x434b950 stores 60000 at +0x3a0 and 525600 at +0x3a8',
            'imm32_525600_sites': [hex(v) for v in sites_525600],
        },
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
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print(f"start_calls={len(result['slow_driver_start']['slot_0x64e7458_calls'])} "
          f"sites_525600={len(result['constant_blocks']['imm32_525600_sites'])}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
