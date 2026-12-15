#!/usr/bin/env python3
"""Bind which node #115 engine values increment the shared height counter (stage 83).

Continues #6081 (fast_height: the slow input takes an Arc clone of the fast
runner's height counter) and #6083 (the counter check runs when engine value
dword +0x0 == 2). This tool binds:

1. the two counter checks: wrapper A at 0x5a055f2 and wrapper B at 0x5a06e2a
   compare engine value dword +0x0 with 2 and skip on any other value; on 2
   they lock-increment [engine value +0x458]+0x10 and compare the new value
   with box +0x28 as read at 0x5a055e6 (A) / 0x5a06e1e (B); equal runs the
   step (A: 0x5a07ec0 at 0x5a05fc9), else the assert slot 0x64e1e68;
2. the counter is shared: 0x4fc1660 reads runner +0xb08 and lock-increments
   its first word (Arc strong count, 0x4fc1753); 0x5a6c364 receives that
   clone in r12, drops the fresh {1,1,box+0x28} Arc at rsp+0x1668
   (0x5a6c3c2..0x5a6c3d0) and stores the clone there (0x5a6c3d6);
3. the slow input's dword +0x0 is 0, not 2: the slot at rsp+0x1240 is set
   to 2 (0x5a6c3b6), dropped unless still 2 (0x5a6c518/0x5a6c520), then set
   to 0 (0x5a6c52f) before the 0x438-byte copy to rsp+0x5508 and the call to
   0x5a08f80; 0x5a08f80 passes that input unchanged in rsi to the fill
   (slot 0x64e80e8 = 0x38c6590), which keeps a tag other than 2 (0x38c65aa);
4. the fast input's dword +0x0 is 2 (0x5a6c0e0, fill at 0x5a6c104) and the
   fast counter starts at the new box +0x28 (0x5a6c0b2, 0x5a6c0dc);
5. which runner reaches which wrapper: the fast apply body 0x4fcb590 (reads
   runner byte +0xb20) calls 0x56186c0 -> wrapper B 0x5a06600; the slow body
   0x4fcac10 (reads runner byte +0xb40) calls 0x59ec200 -> 0x56185e0 ->
   wrapper A 0x5a04e40.

Reading: only engine values built with tag 2 (fast, catch-up) increment and
check the shared counter; the slow engine value (tag 0) holds the shared Arc
but skips the check. The captured binary is not executed. objdump and
readelf are not started. Addresses are ELF virtual addresses.
"""
import argparse
import bisect
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import SHA256, RELATIVE, TARGET, fixed, read_va, relative_relocations, rip_target, text

PACKET = ROOT / 'research/work-items/RE-008-shared-counter-steps-115'

FIXED = {
    # wrapper A (layout A, 0x5a04e40): tag, counter, compare
    0x5a055de: '498b842450040000',      # mov rax, [r12+0x450]     (box)
    0x5a055e6: '488b4028',              # mov rax, [rax+0x28]      (height)
    0x5a055f2: '41833c2402',            # cmp dword [r12], 2
    0x5a055f7: '7550',                  # jne (skip check)
    0x5a055f9: '498b8c2458040000',      # mov rcx, [r12+0x458]
    0x5a05601: 'f048ff4110',            # lock inc qword [rcx+0x10]
    0x5a0561a: '4839c8',                # cmp rax, rcx
    0x5a0563a: '31ff',                  # xor edi, edi
    0x5a0563c: '31c9',                  # xor ecx, ecx
    # wrapper B (layout B, 0x5a06600)
    0x5a06e1e: '488b4728',              # mov rax, [rdi+0x28]      (height)
    0x5a06e2a: '41833f02',              # cmp dword [r15], 2
    0x5a06e2e: '754e',                  # jne (skip check)
    0x5a06e30: '498b8f58040000',        # mov rcx, [r15+0x458]
    0x5a06e37: 'f048ff4110',            # lock inc qword [rcx+0x10]
    0x5a06e4f: '4839c8',                # cmp rax, rcx
    # Arc clone of runner +0xb08 in 0x4fc1660
    0x4fc174c: '488b83080b0000',        # mov rax, [rbx+0xb08]
    0x4fc1753: 'f048ff00',              # lock inc qword [rax]     (strong count)
    # 0x5a6bfb0: fast input tag 2, counter init, slow input Arc swap and tag 0
    0x5a6c0b2: '4c8b7828',              # mov r15, [rax+0x28]      (new box height)
    0x5a6c0dc: '4c897810',              # mov [rax+0x10], r15      (counter = height)
    0x5a6c0e0: '48c78424200e000002000000',  # mov qword [rsp+0xe20], 2
    0x5a6c0fc: '488db424200e0000',      # lea rsi, [rsp+0xe20]
    0x5a6c369: '4989c4',                # mov r12, rax             (clone)
    0x5a6c3b6: '48c784244012000002000000',  # mov qword [rsp+0x1240], 2
    0x5a6c3c2: 'f048ff08',              # lock dec qword [rax]     (fresh Arc)
    0x5a6c3c8: '488dbc2468160000',      # lea rdi, [rsp+0x1668]
    0x5a6c3d6: '4c89a42468160000',      # mov [rsp+0x1668], r12
    0x5a6c518: '83bc244012000002',      # cmp dword [rsp+0x1240], 2
    0x5a6c520: '740d',                  # je (no drop)
    0x5a6c52f: '48c784244012000000000000',  # mov qword [rsp+0x1240], 0
    0x5a6c5cb: '488db42440120000',      # lea rsi, [rsp+0x1240]
    0x5a6c5d3: 'ba38040000',            # mov edx, 0x438
    0x5a6c5f0: '488db42408550000',      # lea rsi, [rsp+0x5508]
    # 0x5a08f80 passes rsi to the fill unchanged
    0x5a08f92: '4c8bb620040000',        # mov r14, [rsi+0x420]
    0x5a08fb4: '488dbc2480040000',      # lea rdi, [rsp+0x480]
    # fill 0x38c6590 keeps a tag other than 2
    0x38c65a1: '48c744240802000000',    # mov qword [rsp+8], 2
    0x38c65aa: '833e02',                # cmp dword [rsi], 2
    0x38c65ad: '751a',                  # jne (copy input)
    # runner bodies
    0x4fcb5b0: '410fb686200b0000',      # movzx eax, byte [r14+0xb20]  (fast)
    0x4fcac4d: '410fb687400b0000',      # movzx eax, byte [r15+0xb40]  (slow)
}
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x5a0561d, b'\x0f\x84', 6, 0x5a05fc1),
    (0x5a05fc9, b'\xe8', 5, 0x5a07ec0),
    (0x5a0563e, b'\xff\x15', 6, 0x64e1e68),
    (0x5a06e52, b'\x0f\x84', 6, 0x5a077d9),
    (0x5a06e73, b'\xff\x15', 6, 0x64e1e68),
    (0x5a6c364, b'\xe8', 5, 0x4f1b280),
    (0x5a6c3d0, b'\xff\x15', 6, 0x64e6eb0),
    (0x5a6c104, b'\xff\x15', 6, 0x64e80e8),
    (0x5a6c5f8, b'\xe8', 5, 0x5a08f80),
    (0x5a08fbc, b'\xff\x15', 6, 0x64e80e8),
)
RELOCS = {0x64e80e8: 0x38c6590}
CHAINS = {
    # target: expected direct caller sites
    0x5a06600: [0x5618710],
    0x56186c0: [0x4fcb795],
    0x5a04e40: [0x5618630],
    0x56185e0: [0x54439ad, 0x59ec2a8],
    0x59ec200: [0x4fcae48],
}
FRAMES = {0x4fcb795: 0x4fcb590, 0x4fcae48: 0x4fcac10, 0x5618710: 0x56186c0,
          0x5618630: 0x56185e0, 0x59ec2a8: 0x59ec200}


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
    _exact_dict(CHAINS, "chains")
    _exact_pinned(CHAINS, "chains")
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_dict(FRAMES, "frames")
    _exact_pinned(FRAMES, "frames")
    _exact_path(PACKET, "packet")
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCS, "relocs")
    _exact_pinned(RELOCS, "relocs")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")

def call_census(data, targets):
    """One scan of .text for E8 rel32 calls landing on any of targets."""
    _exact_image_data(data, "data")
    if type(targets) not in (list, tuple, set, frozenset, dict):
        raise ValueError("targets must be an exact container")
    base, code = text(data)
    want = set(targets)
    out = {t: [] for t in targets}
    for m in re.finditer(rb'\xe8', code):
        i = m.start()
        if i + 5 <= len(code):
            t = base + i + 5 + struct.unpack_from('<i', code, i + 1)[0]
            if t in want:
                out[t].append(base + i)
    return out


def frame_of(fdes):
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    ordered = sorted(fdes, key=lambda f: f['start'])
    starts = [f['start'] for f in ordered]

    def frame(va):
        i = bisect.bisect_right(starts, va) - 1
        if i < 0 or not ordered[i]['start'] <= va < ordered[i]['end']:
            raise ValueError(f'{va:#x} has no FDE')
        return ordered[i]['start']
    return frame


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
    census = call_census(data, CHAINS)
    for target, sites in CHAINS.items():
        if census[target] != sites:
            raise ValueError(f'caller census of {target:#x} changed')
    frame = frame_of(fdes)
    for site, start in FRAMES.items():
        if frame(site) != start:
            raise ValueError(f'{site:#x} left its function')
    # nothing between the fill call's rsi setup and the call rewrites rsi in 0x5a08f80
    window = read_va(data, 0x5a08f8f, 0x5a08fbc - 0x5a08f8f)
    if re.search(rb'[\x48\x4c][\x89\x8b\x8d][\xf6\xc6\xce\xd6\xde\xe6\xee\xfe]|\x48\x8d\x34|\x48\x8d\x74|\x48\x8d\xb4', window):
        raise ValueError('rsi rewritten before the fill call')
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'counter_check': {
            'wrapper_a': {'fn': '0x5a04e40', 'tag_test': '0x5a055f2 cmp dword [r12], 2; jne skips',
                          'increment': '0x5a05601 lock inc [[r12+0x458]+0x10]',
                          'compare': '0x5a0561a counter == box +0x28 read at 0x5a055e6',
                          'equal': '0x5a0561d -> 0x5a05fc1 -> step 0x5a07ec0 (0x5a05fc9)',
                          'unequal': '0x5a0563e slot 0x64e1e68 (assert, edi=0, ecx=0)'},
            'wrapper_b': {'fn': '0x5a06600', 'tag_test': '0x5a06e2a cmp dword [r15], 2; jne skips',
                          'increment': '0x5a06e37 lock inc [[r15+0x458]+0x10]',
                          'compare': '0x5a06e4f counter == box +0x28 read at 0x5a06e1e',
                          'equal': '0x5a06e52 -> 0x5a077d9',
                          'unequal': '0x5a06e73 slot 0x64e1e68'},
        },
        'shared_arc': {
            'clone': '0x4fc174c mov rax, [runner+0xb08]; 0x4fc1753 lock inc [rax] (Arc strong count)',
            'swap': '0x5a6c3c2 lock dec fresh Arc at rsp+0x1668 (drop at 0x5a6c3d0 via slot 0x64e6eb0 when zero); '
                    '0x5a6c3d6 store clone (r12) at rsp+0x1668 = slow input +0x428',
            'fast_init': '0x5a6c0b2/0x5a6c0dc counter = new box +0x28',
        },
        'engine_value_tags': {
            'fast': '0x5a6c0e0 input +0x0 = 2 -> fill 0x5a6c104 -> tag 2 (checks the counter)',
            'slow': '0x5a6c3b6 = 2, 0x5a6c518 drop unless 2, 0x5a6c52f = 0, 0x438 copy to rsp+0x5508, '
                    '0x5a08f80 (0x5a6c5f8) passes rsi to fill 0x5a08fbc -> tag 0 (skips the check)',
            'fill': '0x38c6590 (slot 0x64e80e8): tag 2 -> fresh value tag 2; other tag -> copied unchanged (0x38c65aa)',
        },
        'runner_to_wrapper': {
            'fast': '0x4fcb590 (byte +0xb20 at 0x4fcb5b0) -> 0x56186c0 (0x4fcb795) -> wrapper B 0x5a06600 (0x5618710)',
            'slow': '0x4fcac10 (byte +0xb40 at 0x4fcac4d) -> 0x59ec200 (0x4fcae48) -> 0x56185e0 (0x59ec2a8) '
                    '-> wrapper A 0x5a04e40 (0x5618630); 0x56185e0 also called from 0x5443930 (0x54439ad)',
        },
        'callers': {hex(t): [hex(s) for s in census[t]] for t in sorted(CHAINS)},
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
    print('shared counter: fast tag 2 checks, slow tag 0 skips')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
