#!/usr/bin/env python3
"""Bind the node #115 slow abci driver's receive loop (42nd stage).

Continues #6011 (the driver closure 0x5a34440 started as `node slow
abci_state driver`) and #6014 (the single unbounded send into the `slow abci
block` channel). This tool binds, inside the closure 0x5a34440:

1. start-up: `hardfork_hashes` (15 bytes) is read through 0x5647720; on the
   start, when byte [closure] == 0, the result is sent on a second channel ([closure+0x28]) via
   0x581a4f0, with the counter at [[closure+0x30]+0x10] incremented;
2. a `node_slow` group (9 bytes, 0.5) is built through slot 0x64ebbc8 ->
   0x51c9cb0 at rsp+0x2b8 (the three-observer builder of #5872);
3. the receive: [closure+0x80] is the channel Arc; the list pop 0x58189f0 runs
   on chan+0x1a0 / chan+0x80; an empty result (0x8000000000000001) registers
   the waker at chan+0x100 (slot 0x64e0518) and pops again; a closed channel
   is rx_closed byte chan+0x1b8 == 1 with the message word chan+0x1c0 < 2;
   a taken message subtracts 2 from chan+0x1c0;
4. the wait: the thread parks on [r14+0x18] with timeout 1e9 ns through slot
   0x64e73b8 (a blocking thread, not a task);
5. per message (0x58 bytes; first word 0x8000000000000000 ends the loop):
   - `lock dec [[closure+0x88]+0x10]` -- the counter the sender increments;
   - the wall clock 0x1629690 (slot 0x64e0990) is read; from the second message
     on, the gap since the last one (0x162a290, slot 0x64e0fc0) is turned into
     seconds, clamped to [0, 60.0] (+inf -> 0), and recorded with count 1 into
     the node_slow group through 0x1547530 (slot 0x64e1010), Location
     node/src/abci_latency_sampler.rs:60:41;
   - `get` through 0x4f19fa0 (node.rs:652:42), apply through 0x59edc50,
     `spawn_slow_abci_driver_apply_block` through 0x4e47900 (edx = 1),
     and on a result `spawn_slow_abci_driver_write_greeting` through 0x4f18bd0
     (node.rs:732:40);
   - the message's Vec of 0x28-byte items (an Arc at +0x20 each) is dropped.
6. no 5000 immediate and no read of the counter other than the decrement
   occurs in the closure.

The captured binary is not executed. objdump and readelf are not started.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import direct_calls, read_va, relative_relocations, rip_target, text

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-slow-abci-driver-recv-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

DRIVER = (0x5a34440, 0x5a3539f)
POP = 0x58189f0
SEND2 = 0x581a4f0
SENDER_PUSH = 0x581a2d0
EMPTY = 0x8000000000000001
CLOSED = 0x8000000000000000

FIXED = {
    # start-up: hardfork_hashes read, one send on the second channel
    0x5a3446d: 'b90f000000',                    # mov ecx, 15
    0x5a34517: '803800',                        # cmp byte [rax], 0
    0x5a34554: '488b4830',                      # mov rcx, [rax+0x30]
    0x5a34558: 'f048ff4110',                    # lock inc [rcx+0x10]
    0x5a3455d: '488b5828',                      # mov rbx, [rax+0x28]
    0x5a3457e: '488d5002',                      # lea rdx, [rax+2]
    0x5a3458d: '488dbb80000000',                # lea rdi, [rbx+0x80]
    # node_slow group
    0x5a34685: 'ba09000000',                    # mov edx, 9
    # receive: pop, empty sentinel, waker, closed check, take
    0x5a34899: '4c8b7500',                      # mov r14, [rbp]          (chan Arc)
    0x5a3489d: '498daea0010000',                # lea rbp, [r14+0x1a0]
    0x5a348a4: '498d9e80000000',                # lea rbx, [r14+0x80]
    0x5a348d1: '48b80100000000000080',          # movabs rax, 0x8000000000000001
    0x5a348e4: '498dbe00010000',                # lea rdi, [r14+0x100]    (rx waker)
    0x5a34935: '4180beb801000001',              # cmp byte [r14+0x1b8], 1 (rx closed)
    0x5a3495b: '4883f802',                      # cmp rax, 2
    0x5a34a10: 'f04983aec001000002',            # lock sub [r14+0x1c0], 2
    0x5a34a24: 'f04983aec001000002',            # lock sub [r14+0x1c0], 2
    # park with a 1 s timeout
    0x5a34b56: 'b900ca9a3b',                    # mov ecx, 1000000000
    # per message: end sentinel, counter decrement
    0x5a34c9e: '48b80000000000000080',          # movabs rax, 0x8000000000000000
    0x5a34cb6: '488b8088000000',                # mov rax, [rax+0x88]
    0x5a34cbd: 'f048ff4810',                    # lock dec [rax+0x10]
    # gap: seconds, clamp [0, 60], record count 1
    0x5a34d1c: '83bc24880a000000',              # cmp dword [rsp+0xa88], 0 (first message)
    0x5a34d7d: 'f20f5fc1',                      # maxsd xmm0, xmm1
    0x5a34d89: '7404',                          # je (inf -> 0)
    0x5a34d97: 'f20f5dc1',                      # minsd xmm0, xmm1
    0x5a34d9b: 'be01000000',                    # mov esi, 1
    0x5a34de8: '48c744245003000000',            # mov qword [rsp+0x50], 3 (len "get")
    0x5a34e83: '48c78424f000000022000000',      # len 34
    0x5a34f08: 'ba01000000',                    # mov edx, 1 (blocking)
    0x5a34f74: '48c78424f800000025000000',      # len 37
}
REFERENCES = (
    # (va, prefix, length, target)
    (0x5a3445e, b'\x48\x8d\x15', 7, 0x93b070),   # "hardfork_hashes"
    (0x5a34472, b'\xe8', 5, 0x5647720),
    (0x5a3459c, b'\xe8', 5, SEND2),
    (0x5a3466e, b'\x48\x8d\x35', 7, 0x93b003),   # "node_slow"
    (0x5a3467d, b'\xf2\x0f\x10\x05', 8, 0x459490),
    (0x5a3468a, b'\xff\x15', 6, 0x64ebbc8),
    (0x5a348b6, b'\xe8', 5, POP),
    (0x5a34904, b'\xe8', 5, POP),
    (0x5a348f3, b'\xff\x15', 6, 0x64e0518),
    (0x5a34b5b, b'\xff\x15', 6, 0x64e73b8),
    (0x5a34d16, b'\xff\x15', 6, 0x64e0990),
    (0x5a34d37, b'\xff\x15', 6, 0x64e0fc0),
    (0x5a34d6d, b'\xf2\x0f\x5e\x05', 8, 0x458d50),
    (0x5a34d81, b'\x66\x0f\x2e\x05', 8, 0x459010),
    (0x5a34d8f, b'\xf2\x0f\x10\x05', 8, 0x459718),
    (0x5a34da8, b'\x48\x8d\x15', 7, 0x64a3648),
    (0x5a34daf, b'\xff\x15', 6, 0x64e1010),
    (0x5a34ddc, b'\x48\x8d\x05', 7, 0x93b00c),   # "get"
    (0x5a34e11, b'\x4c\x8d\x0d', 7, 0x64b8a20),
    (0x5a34e18, b'\xe8', 5, 0x4f19fa0),
    (0x5a34e49, b'\xe8', 5, 0x59edc50),
    (0x5a34e74, b'\x48\x8d\x0d', 7, 0x93b00f),
    (0x5a34f0d, b'\xe8', 5, 0x4e47900),
    (0x5a34f65, b'\x48\x8d\x0d', 7, 0x93b031),
    (0x5a34fac, b'\x48\x8d\x0d', 7, 0x64b8a38),
    (0x5a34fb3, b'\xe8', 5, 0x4f18bd0),
)
STRINGS = {
    0x93b070: b'hardfork_hashes',
    0x93b003: b'node_slow',
    0x93b00c: b'get',
    0x93b00f: b'spawn_slow_abci_driver_apply_block',
    0x93b031: b'spawn_slow_abci_driver_write_greeting',
}
SLOTS = {0x64ebbc8: 0x51c9cb0, 0x64e0518: 0x5ce91b0, 0x64e73b8: 0x5bb4670,
         0x64e0990: 0x1629690, 0x64e0fc0: 0x162a290, 0x64e1010: 0x1547530}
CONSTANTS = {0x459490: 0.5, 0x458d50: 1e9, 0x459010: float('inf'), 0x459718: 60.0}
LOCATIONS = {0x64a3648: ('node/src/abci_latency_sampler.rs', 60, 41),
             0x64b8a20: ('node/src/node.rs', 652, 42),
             0x64b8a38: ('node/src/node.rs', 732, 40)}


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
    _exact_int(CLOSED, "closed", 1 << 512, -(1 << 512))
    _exact_dict(CONSTANTS, "constants")
    _exact_pinned(CONSTANTS, "constants", allow_float=True)
    _exact_tuple(DRIVER, "driver")
    _exact_pinned(DRIVER, "driver")
    _exact_int(EMPTY, "empty", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_dict(LOCATIONS, "locations")
    _exact_pinned(LOCATIONS, "locations")
    _exact_path(PACKET, "packet")
    _exact_int(POP, "pop", 1 << 512, -(1 << 512))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_int(SEND2, "send2", 1 << 512, -(1 << 512))
    _exact_int(SENDER_PUSH, "sender push", 1 << 512, -(1 << 512))
    _exact_str(SHA256, "sha256")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")

def fixed(data, va, expect):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(expect, "expect")
    if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
        raise ValueError(f'instruction at {va:#x} changed')


def location(data, rel, va):
    _exact_image_data(data, "data")
    _exact_dict(rel, "rel")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    ptr = rel.get(va)
    if ptr is None:
        raise ValueError(f'Location {va:#x} lost its relocation')
    length, line, col = struct.unpack('<QII', read_va(data, va + 8, 16))
    return read_va(data, ptr, length).decode(), line, col


def gap_seconds(secs, nanos):
    """Model of 0x5a34d3d..0x5a34d97: seconds from the duration, clamped."""
    _exact_int(secs, "secs", 1 << 512, -(1 << 512))
    _exact_int(nanos, "nanos", 1 << 512, -(1 << 512))
    x = max(float(secs) + float(nanos) / 1e9, 0.0)
    x = 0.0 if x == float('inf') else x
    return min(60.0, x)


def driver_scan(data):
    """Inside the closure: 0x1388 immediates and every [reg+0x10] counter access."""
    _exact_image_data(data, "data")
    base, code = text(data)
    body = code[DRIVER[0] - base:DRIVER[1] - base]
    imm5000 = [hex(DRIVER[0] + m.start()) for m in re.finditer(rb'\x88\x13\x00\x00', body)]
    incdec = [hex(DRIVER[0] + m.start()) for m in re.finditer(rb'\xf0\x48\xff[\x41\x48]\x10', body)]
    return imm5000, incdec


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    for va, expect in STRINGS.items():
        if read_va(data, va, len(expect)) != expect:
            raise ValueError(f'string at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in SLOTS.items():
        if rel.get(slot) != target:
            raise ValueError(f'slot {slot:#x} changed')
    for va, value in CONSTANTS.items():
        if struct.unpack('<d', read_va(data, va, 8))[0] != value:
            raise ValueError(f'constant at {va:#x} changed')
    locs = {}
    for va, expect in LOCATIONS.items():
        got = location(data, rel, va)
        if got != expect:
            raise ValueError(f'Location {va:#x} changed')
        locs[hex(va)] = '%s:%d:%d' % got
    if not any(f['start'] == DRIVER[0] and f['end'] == DRIVER[1] for f in fdes):
        raise ValueError('driver FDE changed')
    pops = direct_calls(data, POP)
    if [v for v in pops if DRIVER[0] <= v < DRIVER[1]] != [0x5a348b6, 0x5a34904]:
        raise ValueError('pop census changed')
    if direct_calls(data, SENDER_PUSH) != [0x5a6fe24]:
        raise ValueError('sender push census changed')
    imm5000, incdec = driver_scan(data)
    samples = {'-1s': gap_seconds(-1, 0), '0.25s': gap_seconds(0, 250000000),
               '59.5s': gap_seconds(59, 500000000), '3600s': gap_seconds(3600, 0)}
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'driver': {'fde': [hex(v) for v in DRIVER]},
        'startup': {
            'read': 'hardfork_hashes (15) via 0x5647720 -> rsp+0x2b8',
            'second_channel_send': 'at start, when byte [closure] == 0 (0x5a34517): [[closure+0x30]+0x10] += 1; chan [closure+0x28]; '
                                   'message word +0x1c0 += 2; push 0x581a4f0 on chan+0x80; wake chan+0x110',
            'group': 'node_slow (9), 0.5 via slot 0x64ebbc8 -> 0x51c9cb0 at rsp+0x2b8',
        },
        'receive': {
            'channel': '[closure+0x80]',
            'pop': '0x58189f0(chan+0x1a0, chan+0x80) at 0x5a348b6 and 0x5a34904 (after the waker)',
            'empty': hex(EMPTY) + ' -> register waker chan+0x100 via slot 0x64e0518 -> 0x5ce91b0, pop again',
            'closed': 'byte chan+0x1b8 == 1 and word chan+0x1c0 < 2 -> end',
            'taken': 'lock sub chan+0x1c0, 2',
            'wait': 'park on [r14+0x18] with 1e9 ns timeout via slot 0x64e73b8 -> 0x5bb4670',
            'pop_callers_outside_driver': [hex(v) for v in pops if not DRIVER[0] <= v < DRIVER[1]],
        },
        'per_message': {
            'size': '0x58 bytes; first word 0x8000000000000000 ends the loop (0x5a34cab -> 0x5a350c5)',
            'counter': 'lock dec [[closure+0x88]+0x10] at 0x5a34cbd',
            'gap': 'wall clock 0x1629690; from the 2nd message, duration 0x162a290 -> secs + nanos/1e9, '
                   'max 0, +inf -> 0, min 60.0; recorded count 1 via 0x1547530 into rsp+0x2b8',
            'gap_samples': samples,
            'apply': 'get (3) via 0x4f19fa0; 0x59edc50; spawn_slow_abci_driver_apply_block (34) via 0x4e47900 edx=1; '
                     'on a result spawn_slow_abci_driver_write_greeting (37) via 0x4f18bd0',
            'drop': 'Vec of 0x28-byte items, Arc at +0x20 each',
        },
        'locations': locs,
        'driver_scan': {'imm_5000': imm5000, 'lock_inc_dec_plus_0x10': incdec},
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
    print('scan', result['driver_scan'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
