#!/usr/bin/env python3
"""Bind the node #115 node_slow_abci_engine runner built by 0x5649680 (39th stage).

0x5a6bfb0 calls the fast runner builder 0x567bd50 directly (#5916) and passes
the engine value with the 21-byte name `node_slow_abci_engine` to slot
0x64ebc98, which is relocated to 0x5649680. This tool binds:

1. the call site: lea rdx -> `node_slow_abci_engine`, ecx = 0x15, call
   [0x64ebc98]; 0x5649680 has no direct caller, the fast builder has one
   (0x5a6c21c);
2. a pool: slot 0x64e1210 (-> 0x1563a60) is called with edi = 3, esi = 0x10
   and the 23-byte name `SlowAbciThreadPool::new`; its result lands at
   runner +0xb48;
3. two f64 maps keyed by `compute_write/spawn_slow_abci_driver_apply_block`
   (0x30 bytes): 0.05 inserted by 0x51d4530 and 0.35 by 0x51d4df0, both
   B-tree inserts (len u16 +0x112, children +0x118, values +0xb8, key compare
   through memcmp);
4. the runner layout shared with the fast runner 0x567bd50: a 0x478-byte
   tagged engine value at +0x6a8, two 0x2a8-byte values at +0x158 and +0x400
   built by slot 0x64e5c00 (-> 0x47721f0, ecx 1 then 0), 1000000000 at +0x128,
   the RwLock Location net_utils/src/rw_lock.rs:110:14 passed to slot
   0x64e1078 (-> 0x154c700);
5. what only the slow runner adds: setne of the byte behind slot 0x64e5bf8 at
   +0xb40 (the fast runner stores its byte at +0xb20), the pool at +0xb48, and
   two blocks {0, 60000, 525600, 0} at +0xb20 and +0xb50.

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
from freeze_snapshot_115 import (SHA256, direct_calls, fixed, read_va, relative_relocations,
                                 rip_target, text)

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-slow-abci-engine-115'

SLOW = 0x5649680
FAST = 0x567bd50
CALLER_SLOT = 0x64ebc98
POOL_SLOT, POOL = 0x64e1210, 0x1563a60
LOCK_SLOT, LOCK = 0x64e1078, 0x154c700
PART_SLOT, PART = 0x64e5c00, 0x47721f0
BYTE_SLOT, BYTE_CELL = 0x64e5bf8, 0x64fdc1c
MEMCPY_SLOT = 0x64df508
LOCATION = 0x64ab898
INSERT_A, INSERT_B = 0x51d4530, 0x51d4df0

STRINGS = {
    0x93afc4: b'node_slow_abci_engine',
    0x92a814: b'SlowAbciThreadPool::new',
    0x92a82b: b'compute_write/spawn_slow_abci_driver_apply_block',
    0x432e59: b'net_utils/src/rw_lock.rs',
}
F64 = {0x459038: 0.05, 0x458f50: 0.35}

FIXED = {
    # call site in 0x5a6bfb0
    0x5a6c614: 'b915000000',                  # mov ecx, 0x15 (len node_slow_abci_engine)
    # pool
    0x56496a4: 'bf03000000',                  # mov edi, 3
    0x56496a9: 'be10000000',                  # mov esi, 0x10
    0x56496ae: 'b917000000',                  # mov ecx, 0x17 (len SlowAbciThreadPool::new)
    # two maps keyed by the 0x30-byte name
    0x5649703: 'ba30000000',                  # mov edx, 0x30
    0x5649791: 'ba30000000',                  # mov edx, 0x30
    # the two 0x2a8 parts: flag 1 then 0
    0x5649b01: 'b901000000',                  # mov ecx, 1
    0x5649b5e: '31c9',                        # xor ecx, ecx
    # slow runner layout
    0x5649b66: '498dbea8060000',              # lea rdi, [r14+0x6a8]
    0x5649b7c: 'ba78040000',                  # mov edx, 0x478
    0x5649bb4: '498dbe58010000',              # lea rdi, [r14+0x158]
    0x5649bc3: 'baa8020000',                  # mov edx, 0x2a8
    0x5649bcb: '498dbe00040000',              # lea rdi, [r14+0x400]
    0x5649bda: 'baa8020000',                  # mov edx, 0x2a8
    0x5649bfa: '41c78628010000' '00ca9a3b',   # mov dword [r14+0x128], 1000000000
    0x5649c35: '49c786200b0000' '00000000',   # mov qword [r14+0xb20], 0
    0x5649c40: '49c786280b0000' '60ea0000',   # mov qword [r14+0xb28], 60000
    0x5649c4b: '49c786300b0000' '20050800',   # mov qword [r14+0xb30], 525600
    0x5649c56: '49c786380b0000' '00000000',   # mov qword [r14+0xb38], 0
    0x5649c61: '410f9586400b0000',            # setne byte [r14+0xb40]
    0x5649c69: '488b442408',                  # mov rax, [rsp+8] (pool result)
    0x5649c6e: '498986480b0000',              # mov [r14+0xb48], rax
    0x5649c75: '49c786500b0000' '00000000',   # mov qword [r14+0xb50], 0
    0x5649c80: '49c786580b0000' '60ea0000',   # mov qword [r14+0xb58], 60000
    0x5649c8b: '49c786600b0000' '20050800',   # mov qword [r14+0xb60], 525600
    0x5649c96: '49c786680b0000' '00000000',   # mov qword [r14+0xb68], 0
    # fast runner layout (same offsets)
    0x567c0c7: '498dbda8060000',              # lea rdi, [r13+0x6a8]
    0x567c0dd: 'ba78040000',                  # mov edx, 0x478
    0x567c0fa: '410f9585200b0000',            # setne byte [r13+0xb20]
    0x567c139: '498dbd58010000',              # lea rdi, [r13+0x158]
    0x567c148: 'baa8020000',                  # mov edx, 0x2a8
    0x567c14f: '498dbd00040000',              # lea rdi, [r13+0x400]
    0x567c15e: 'baa8020000',                  # mov edx, 0x2a8
    0x567c165: '41c78528010000' '00ca9a3b',   # mov dword [r13+0x128], 1000000000
    # B-tree f64 inserts
    0x51d4567: '0fb7a912010000',              # movzx ebp, word [rcx+0x112]
    0x51d45fa: '4a8b8ce918010000',            # mov rcx, [rcx+r13*8+0x118]
    0x51d461c: 'f2420f118ce8b8000000',        # movsd [rax+r13*8+0xb8], xmm1
    0x51d4e27: '0fb7a912010000',              # movzx ebp, word [rcx+0x112]
    0x51d4edc: 'f2420f118ce8b8000000',        # movsd [rax+r13*8+0xb8], xmm1
}
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x5a6c5fd, b'\x48\x8d\x15', 7, 0x93afc4),
    (0x5a6c619, b'\xff\x15', 6, CALLER_SLOT),
    (0x564969d, b'\x48\x8d\x15', 7, 0x92a814),
    (0x56496b3, b'\xff\x15', 6, POOL_SLOT),
    (0x56496ec, b'\x48\x8d\x35', 7, 0x92a82b),
    (0x56496fb, b'\xf2\x0f\x10\x05', 8, 0x459038),
    (0x564977a, b'\x48\x8d\x35', 7, 0x92a82b),
    (0x5649789, b'\xf2\x0f\x10\x05', 8, 0x458f50),
    (0x5649864, b'\x48\x8b\x05', 7, BYTE_SLOT),
    (0x56498c8, b'\x48\x8d\x15', 7, LOCATION),
    (0x56498df, b'\xff\x15', 6, LOCK_SLOT),
    (0x5649b06, b'\xff\x15', 6, PART_SLOT),
    (0x5649b60, b'\xff\x15', 6, PART_SLOT),
    (0x5649b75, b'\x4c\x8b\x3d', 7, MEMCPY_SLOT),
    (0x567be4e, b'\xff\x15', 6, LOCK_SLOT),
    (0x567c074, b'\xff\x15', 6, PART_SLOT),
    (0x567c0c1, b'\xff\x15', 6, PART_SLOT),
    (0x51d45ad, b'\xff\x15', 6, 0x64dfb50),
)
DIRECT = (
    (0x5649708, INSERT_A),
    (0x5649796, INSERT_B),
    (0x5a6c21c, FAST),
)
RELOCATIONS = {CALLER_SLOT: SLOW, POOL_SLOT: POOL, LOCK_SLOT: LOCK, PART_SLOT: PART,
               BYTE_SLOT: BYTE_CELL, LOCATION: 0x432e59}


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
    _exact_int(BYTE_CELL, "byte cell", 1 << 512, -(1 << 512))
    _exact_int(BYTE_SLOT, "byte slot", 1 << 512, -(1 << 512))
    _exact_int(CALLER_SLOT, "caller slot", 1 << 512, -(1 << 512))
    _exact_tuple(DIRECT, "direct")
    _exact_pinned(DIRECT, "direct")
    _exact_dict(F64, "f64")
    _exact_pinned(F64, "f64", allow_float=True)
    _exact_int(FAST, "fast", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(INSERT_A, "insert a", 1 << 512, -(1 << 512))
    _exact_int(INSERT_B, "insert b", 1 << 512, -(1 << 512))
    _exact_int(LOCATION, "location", 1 << 512, -(1 << 512))
    _exact_int(LOCK, "lock", 1 << 512, -(1 << 512))
    _exact_int(LOCK_SLOT, "lock slot", 1 << 512, -(1 << 512))
    _exact_int(MEMCPY_SLOT, "memcpy slot", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_int(PART, "part", 1 << 512, -(1 << 512))
    _exact_int(PART_SLOT, "part slot", 1 << 512, -(1 << 512))
    _exact_int(POOL, "pool", 1 << 512, -(1 << 512))
    _exact_int(POOL_SLOT, "pool slot", 1 << 512, -(1 << 512))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCATIONS, "relocations")
    _exact_pinned(RELOCATIONS, "relocations")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(SLOW, "slow", 1 << 512, -(1 << 512))
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")

def slot_calls(data, slot):
    _exact_image_data(data, "data")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    base, code = text(data)
    out = []
    for m in re.finditer(rb'\xff\x15', code):
        i = m.start()
        if i + 6 <= len(code) and base + i + 6 + struct.unpack_from('<i', code, i + 2)[0] == slot:
            out.append(base + i)
    return out


def glob_dat_symbol(data, slot):
    _exact_image_data(data, "data")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    from elf_index import sections
    secs = sections(data)
    for sec in secs:
        if sec['type'] != 4:
            continue
        for va, info, _ in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
            if va == slot and info & 0xffffffff == 6:
                index = info >> 32
                dynsym = next(s for s in secs if s['name'] == '.dynsym')
                dynstr = next(s for s in secs if s['name'] == '.dynstr')
                name_off = struct.unpack_from('<I', data, dynsym['offset'] + 24 * index)[0]
                start = dynstr['offset'] + name_off
                return data[start:data.index(b'\0', start)].decode()
    return None


def location(data, va):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    raw = read_va(data, va, 24)
    length, line, col = struct.unpack_from('<QII', raw, 8)
    return length, line, col


def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    for va, target in DIRECT:
        if va not in direct_calls(data, target):
            raise ValueError(f'direct call at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in RELOCATIONS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    for va, text_bytes in STRINGS.items():
        if read_va(data, va, len(text_bytes)) != text_bytes:
            raise ValueError(f'string at {va:#x} changed')
    for va, value in F64.items():
        if struct.unpack('<d', read_va(data, va, 8))[0] != value:
            raise ValueError(f'f64 at {va:#x} changed')
    if glob_dat_symbol(data, 0x64dfb50) != 'memcmp':
        raise ValueError('B-tree key compare symbol changed')
    loc_len, loc_line, loc_col = location(data, LOCATION)
    if (loc_len, loc_line, loc_col) != (len(STRINGS[0x432e59]), 110, 14):
        raise ValueError('rw_lock Location changed')

    starts = {f['start'] for f in fdes}
    if SLOW not in starts or FAST not in starts:
        raise ValueError('runner builders no longer start an FDE')
    slow_slot_calls = slot_calls(data, CALLER_SLOT)
    slow_direct = direct_calls(data, SLOW)
    fast_direct = direct_calls(data, FAST)
    if slow_direct or fast_direct != [0x5a6c21c] or slow_slot_calls != [0x5a6c619]:
        raise ValueError('builder call census changed')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'call_site': {
            'caller': '0x5a6bfb0',
            'fast_builder_direct_calls': [hex(v) for v in fast_direct],
            'slow_builder_direct_calls': [hex(v) for v in slow_direct],
            'slow_builder_slot': hex(CALLER_SLOT) + ' -> ' + hex(SLOW),
            'slow_builder_slot_calls': [hex(v) for v in slow_slot_calls],
            'name': STRINGS[0x93afc4].decode() + ' (ecx = 0x15)',
        },
        'pool': {
            'slot': hex(POOL_SLOT) + ' -> ' + hex(POOL),
            'args': 'edi = 3, esi = 0x10, rdx = %r, ecx = 0x17' % STRINGS[0x92a814].decode(),
            'stored_at': '+0xb48',
        },
        'maps': {
            'key': STRINGS[0x92a82b].decode(),
            'inserts': {hex(INSERT_A): 0.05, hex(INSERT_B): 0.35},
            'btree': 'len u16 +0x112, keys from +0x10 compared with memcmp, values f64 +0xb8 + 8*i, '
                     'children +0x118 + 8*i; an equal key overwrites the value',
        },
        'runner_layout': {
            'shared_with_fast': {
                '+0x6a8': '0x478 bytes: tag qword then the 0x470 engine value (#5916)',
                '+0x158': '0x2a8 bytes from slot %s -> %s, ecx = 1' % (hex(PART_SLOT), hex(PART)),
                '+0x400': '0x2a8 bytes from slot %s -> %s, ecx = 0' % (hex(PART_SLOT), hex(PART)),
                '+0x128': 'dword 1000000000',
                'lock_location': '%s:%d:%d via slot %s -> %s'
                                 % (STRINGS[0x432e59].decode(), loc_line, loc_col, hex(LOCK_SLOT), hex(LOCK)),
            },
            'fast_only': {'+0xb20': 'setne byte (source not mapped here)'},
            'slow_only': {
                '+0xb20': '{0, 60000, 525600, 0} (qwords)',
                '+0xb40': 'setne of the byte behind slot %s (-> %s)' % (hex(BYTE_SLOT), hex(BYTE_CELL)),
                '+0xb48': 'pool',
                '+0xb50': '{0, 60000, 525600, 0} (qwords)',
            },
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
    print('slow builder slot calls=%s' % result['call_site']['slow_builder_slot_calls'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
