#!/usr/bin/env python3
"""Bind the node #115 slow abci driver's thread-pool step 0x59edc50 (43rd stage).

The 42nd stage found that the slow driver (closure 0x5a34440) pops one
0x58-byte message per block, then calls 0x59edc50 and runs
`spawn_slow_abci_driver_apply_block` through the blocking helper 0x4e47900.
This tool binds:

1. the one call of 0x59edc50 (0x5a34e49): the pool is the slow runner's
   `+0xb48` (loaded as `[[closure+0x78]+0xb58]`, runner data at Arc +0x10) plus
   0x80; the input is the message at driver `rsp+0x100`; the fourth argument
   points at closure byte `+0xb0`;
2. 0x59edc50 itself: a thread-local worker check (fs:-0x488) selects one of
   three paths: no worker -> 0x4f0c910 with job vtable 0x64b7070; a worker of
   another pool (worker `+0x110` + 0x80 != pool) -> 0x59e9610; a worker of
   this pool -> inline: copy the closure byte, start an empty Vec
   {0, 8, 0}, take the message's slice (`+0x8` pointer, `+0x10` length) and
   call 0x3d9ce60, which tail-jumps to the vendored rayon collect 0x4301e90;
3. the outer parallel map: 0x3ec1b80 walks 0x28-byte items
   (`lea rsi,[r14+r14*4]; lea rsi,[r9+rsi*8]`); the fold 0x3713530 reads
   item `+0x20` as a pointer p, takes p's slice at `+0x18`/`+0x20`, and calls
   0x3d9d160 (tail jump to the second collect 0x4301ce0) with the same byte;
   each item yields a 0x18-byte Vec;
4. the inner parallel map: 0x4301ce0 allocates 0x70-byte outputs, its
   bridge 0x3ebdd10 walks 0x168-byte inputs, and the fold 0x3713300 calls
   0x36c2050 once per input; a returned word 0x1a3 stops the fold;
5. the driver passes the result with the name
   `spawn_slow_abci_driver_apply_block` (0x22 bytes) to 0x4e47900, edx = 1;
6. a census over the ten functions on this path: no RIP-relative f64 load
   and no direct call to the map inserts 0x51d4530 / 0x51d4df0 (#6010).

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses; ends are exclusive.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import direct_calls, fixed, read_va, relative_relocations, text

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-slow-abci-apply-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

INSTALL = 0x59edc50
DRIVER = 0x5a34440
COLLECT_OUTER = (0x3d9ce60, 0x4301e90)
BRIDGE_OUTER = 0x3ec1b80
FOLD_OUTER = 0x3713530
COLLECT_INNER = (0x3d9d160, 0x4301ce0)
BRIDGE_INNER = 0x3ebdd10
FOLD_INNER = 0x3713300
ACTION_MAP = 0x36c2050
BLOCKING = 0x4e47900
COLD, CROSS, COLD_JOB = 0x4f0c910, 0x59e9610, 0x64b7070
MAP_INSERTS = (0x51d4530, 0x51d4df0)
NAME = (0x93b00f, b'spawn_slow_abci_driver_apply_block')
LOC_COLLECT = 0x6484208
LOC_CONSUMER = 0x6468dd0
LOC_TOO_MANY = 0x6467920

FIXED = {
    # driver: pop, closure byte pointer, pool, message, call
    0x5a34a24: 'f04983aec001000002',      # lock sub [r14+0x1c0], 2      (one message taken)
    0x5a346ad: '488b542410',              # mov rdx, [rsp+0x10]          (closure)
    0x5a346d9: '488d8ab0000000',          # lea rcx, [rdx+0xb0]
    0x5a346e0: '48898c2460010000',        # mov [rsp+0x160], rcx
    0x5a34e22: '488b4378',                # mov rax, [rbx+0x78]          (slow runner Arc)
    0x5a34e26: '488bb0580b0000',          # mov rsi, [rax+0xb58]         (runner +0xb48)
    0x5a34e2d: '4883ee80',                # sub rsi, -0x80
    0x5a34e39: '488d942400010000',        # lea rdx, [rsp+0x100]         (message)
    0x5a34e41: '488b8c2460010000',        # mov rcx, [rsp+0x160]
    0x5a34e83: '48c78424f000000022000000',  # name length 0x22
    0x5a34f08: 'ba01000000',              # mov edx, 1
    # 0x59edc50: three paths
    0x59edc60: '48c7c078fbffff',          # mov rax, -0x488
    0x59edc67: '64488b10',                # mov rdx, fs:[rax]            (worker)
    0x59edc6b: '4885d2',                  # test rdx, rdx
    0x59edc6e: '747a',                    # je cold
    0x59edc70: '488b8210010000',          # mov rax, [rdx+0x110]
    0x59edc77: '4883e880',                # sub rax, -0x80
    0x59edc7b: '4839f0',                  # cmp rax, rsi
    0x59edc7e: '0f858b000000',            # jne cross
    0x59edc84: '410fb600',                # movzx eax, byte [r8]
    0x59edc8c: '410f104608',              # movups xmm0, [r14+0x8]       (slice)
    0x59edc9a: '48c744241008000000',      # Vec ptr = 8 (empty)
    # collect entries
    0x3d9ce60: '4889f2488b7608',
    0x3d9d160: '4889f2488b7608',
    # outer bridge: 0x28-byte items
    0x3ec1bd3: '4b8d34b6',                # lea rsi, [r14+r14*4]
    0x3ec1bd7: '498d34f1',                # lea rsi, [r9+rsi*8]
    # outer fold
    0x3713570: '4b8d0476',                # lea rax, [r14+r14*2]         (0x18-byte outputs)
    0x3713579: '488d2cc1',                # lea rbp, [rcx+rax*8]
    0x3713594: '488b4b20',                # mov rcx, [rbx+0x20]          (item +0x20)
    0x3713598: '0fb600',                  # movzx eax, byte [rax]
    0x371359f: '0f104118',                # movups xmm0, [rcx+0x18]      (p slice)
    # inner
    0x4301d21: '496bef70',                # imul rbp, r15, 0x70
    0x3ebdd63: '4969f668010000',          # imul rsi, r14, 0x168
    0x371334d: '4d6bee70',                # imul r13, r14, 0x70
    0x37133b8: '66817c2420a301',          # cmp word [rsp+0x20], 0x1a3
    0x37133bf: '0f84ce000000',            # je end
}
CALLS = (
    # (call site, target)
    (0x5a34e49, INSTALL),
    (0x59edcc5, COLLECT_OUTER[0]),
    (0x59edd08, COLD),
    (0x59edd15, CROSS),
    (0x3ec1c0c, FOLD_OUTER),
    (0x37135da, COLLECT_INNER[0]),
    (0x3ebdd9e, FOLD_INNER),
    (0x37133b3, ACTION_MAP),
    (0x5a34f0d, BLOCKING),
)
JUMPS = ((0x3d9ce67, COLLECT_OUTER[1]), (0x3d9d167, COLLECT_INNER[1]))
LEAS = ((0x59edcf9, COLD_JOB), (0x5a34e74, NAME[0]),
        (0x4301fea, LOC_CONSUMER), (0x4302027, LOC_COLLECT), (0x3713667, LOC_TOO_MANY))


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
    _exact_int(ACTION_MAP, "action map", 1 << 512, -(1 << 512))
    _exact_int(BLOCKING, "blocking", 1 << 512, -(1 << 512))
    _exact_int(BRIDGE_INNER, "bridge inner", 1 << 512, -(1 << 512))
    _exact_int(BRIDGE_OUTER, "bridge outer", 1 << 512, -(1 << 512))
    _exact_tuple(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_int(COLD, "cold", 1 << 512, -(1 << 512))
    _exact_int(COLD_JOB, "cold job", 1 << 512, -(1 << 512))
    _exact_tuple(COLLECT_INNER, "collect inner")
    _exact_pinned(COLLECT_INNER, "collect inner")
    _exact_tuple(COLLECT_OUTER, "collect outer")
    _exact_pinned(COLLECT_OUTER, "collect outer")
    _exact_int(CROSS, "cross", 1 << 512, -(1 << 512))
    _exact_int(DRIVER, "driver", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(FOLD_INNER, "fold inner", 1 << 512, -(1 << 512))
    _exact_int(FOLD_OUTER, "fold outer", 1 << 512, -(1 << 512))
    _exact_int(INSTALL, "install", 1 << 512, -(1 << 512))
    _exact_tuple(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_tuple(LEAS, "leas")
    _exact_pinned(LEAS, "leas")
    _exact_int(LOC_COLLECT, "loc collect", 1 << 512, -(1 << 512))
    _exact_int(LOC_CONSUMER, "loc consumer", 1 << 512, -(1 << 512))
    _exact_int(LOC_TOO_MANY, "loc too many", 1 << 512, -(1 << 512))
    _exact_tuple(MAP_INSERTS, "map inserts")
    _exact_pinned(MAP_INSERTS, "map inserts")
    _exact_tuple(NAME, "name")
    _exact_pinned(NAME, "name")
    _exact_path(PACKET, "packet")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")

def rel32(data, va, opcode):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(opcode, "opcode", 1 << 512, -(1 << 512))
    raw = read_va(data, va, 5)
    if raw[0] != opcode:
        raise ValueError(f'instruction at {va:#x} changed')
    return va + 5 + struct.unpack_from('<i', raw, 1)[0]


def lea_rip(data, va):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    raw = read_va(data, va, 7)
    if raw[1] != 0x8d or raw[0] not in (0x48, 0x4c):
        raise ValueError(f'instruction at {va:#x} changed')
    return va + 7 + struct.unpack_from('<i', raw, 3)[0]


def location(data, rel, va):
    _exact_image_data(data, "data")
    _exact_dict(rel, "rel")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    target = rel.get(va)
    if not target:
        raise ValueError(f'Location {va:#x} has no relocation')
    length, line, col = struct.unpack('<QII', read_va(data, va + 8, 16))
    return read_va(data, target, length).decode(), line, col


def extent(fdes, va):
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    hits = [f for f in fdes if f['start'] <= va < f['end']]
    if len(hits) != 1:
        raise ValueError(f'{va:#x} is not in exactly one FDE')
    return hits[0]['start'], hits[0]['end']


def census(data, fdes, starts):
    """RIP-relative movsd loads and direct calls to the #6010 map inserts, per function."""
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    if type(starts) not in (list, tuple):
        raise ValueError("starts must be an exact list or tuple")
    base, code = text(data)
    out = {}
    for start in starts:
        lo, hi = extent(fdes, start)
        seg = code[lo - base:hi - base]
        f64 = [m.start() for m in re.finditer(rb'\xf2[\x40-\x4f]?\x0f\x10[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', seg)]
        inserts = [i for i in range(len(seg) - 4) if seg[i] == 0xe8
                   and lo + i + 5 + struct.unpack_from('<i', seg, i + 1)[0] in MAP_INSERTS]
        out[hex(start)] = {'extent': [hex(lo), hex(hi)], 'f64_rip_loads': len(f64), 'map_insert_calls': len(inserts)}
    return out


def slot_calls_in(data, fdes, start):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    base, code = text(data)
    lo, hi = extent(fdes, start)
    seg = code[lo - base:hi - base]
    return sorted({lo + m.start() + 6 + struct.unpack_from('<i', seg, m.start() + 2)[0]
                   for m in re.finditer(rb'\xff\x15', seg) if m.start() + 6 <= len(seg)})


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, target in CALLS:
        if rel32(data, va, 0xe8) != target:
            raise ValueError(f'call at {va:#x} changed')
    for va, target in JUMPS:
        if rel32(data, va, 0xe9) != target:
            raise ValueError(f'jump at {va:#x} changed')
    for va, target in LEAS:
        if lea_rip(data, va) != target:
            raise ValueError(f'reference at {va:#x} changed')
    if read_va(data, NAME[0], len(NAME[1])) != NAME[1]:
        raise ValueError('step name changed')
    if direct_calls(data, INSTALL) != [0x5a34e49]:
        raise ValueError('0x59edc50 caller census changed')
    if extent(fdes, 0x5a34e49)[0] != DRIVER:
        raise ValueError('driver extent changed')
    rel = relative_relocations(data)
    locs = {hex(va): location(data, rel, va) for va in (LOC_COLLECT, LOC_CONSUMER, LOC_TOO_MANY)}
    if not all(path.endswith(('rayon/src/iter/collect/mod.rs', 'rayon/src/iter/collect/consumer.rs'))
               for path, _, _ in locs.values()):
        raise ValueError('collect Locations changed')
    slots = slot_calls_in(data, fdes, ACTION_MAP)
    path = (INSTALL, COLLECT_OUTER[0], COLLECT_OUTER[1], BRIDGE_OUTER, FOLD_OUTER,
            COLLECT_INNER[0], COLLECT_INNER[1], BRIDGE_INNER, FOLD_INNER, BLOCKING)
    counts = census(data, fdes, path)
    if any(v['f64_rip_loads'] or v['map_insert_calls'] for v in counts.values()):
        raise ValueError('threshold census changed')
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'call': {
            'site': '0x5a34e49 in driver 0x5a34440 (only direct call of 0x59edc50)',
            'pool': 'rsi = [[closure+0x78]+0xb58] + 0x80 (slow runner +0xb48, runner at Arc +0x10)',
            'input': 'rdx = driver rsp+0x100, filled from the popped message (lock sub [chan+0x1c0], 2 at 0x5a34a24)',
            'byte': 'rcx -> closure +0xb0 (0x5a346d9)',
        },
        'install': {
            'no_worker': 'fs:-0x488 == 0 -> 0x4f0c910 with job 0x64b7070',
            'other_pool': '[worker+0x110] + 0x80 != pool -> 0x59e9610',
            'this_pool': 'Vec {0, 8, 0}; slice [msg+0x8]/[msg+0x10]; call 0x3d9ce60 -> jmp 0x4301e90',
            'returns': '[out+0x0..0x18] Vec, [out+0x18] = message pointer',
        },
        'outer_map': {
            'item_size': '0x28 (0x3ec1bd3)',
            'per_item': 'p = [item+0x20]; slice [p+0x18]/[p+0x20]; 0x3d9d160 -> jmp 0x4301ce0',
            'output_size': '0x18 per item (0x3713570)',
        },
        'inner_map': {
            'input_size': '0x168 (0x3ebdd63)',
            'output_size': '0x70 (0x4301d21, 0x371334d)',
            'per_input': '0x36c2050; word 0x1a3 ends the fold (0x37133b8)',
            'action_map_slot_calls': len(slots),
        },
        'apply': 'name %s (%d bytes) -> 0x4e47900, edx = 1' % (NAME[1].decode(), len(NAME[1])),
        'locations': {k: '%s:%d:%d' % v for k, v in locs.items()},
        'threshold_census': counts,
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
    print(f"action_map_slot_calls={result['inner_map']['action_map_slot_calls']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
