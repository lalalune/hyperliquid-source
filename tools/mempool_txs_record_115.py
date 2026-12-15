#!/usr/bin/env python3
"""Bind the node #115 global extra-flush byte and the mempool_txs record (tenth stage).

Continues the line-writer packets. The ninth stage found that the second task
spawned by 0x5a81ed0 (poll 0x5a82670) calls the line write 0x4e3eaa0 once,
at 0x5a88864, with a record at rsp+0x1420, and that the write flushes again
when the writer flush byte (+0xaa) and the global byte 0x64ffe50 are both
set. This tool binds:

1. the global byte 0x64ffe50 (.bss, zero at load): its only GOT slot
   0x64e0f88; 101 slot loads in .text, 100 of them `movzx eax, byte [rax]`
   reads and one `mov byte [rsi], 1` write at 0x51cf3e7;
2. the writer 0x51cf360 (slot 0x64e7428, two calls): it stores 1 only when
   argument byte +0x20 is not zero; argument bytes +0x21 and +0x22 both set
   reach the panic text "cannot set both batch_by_block and
   stream_with_block_info" (0x91fd5f);
3. the poll path to the write: a two-word value is stored at future +0x190
   / +0x198 and copied to +0x2d60 / +0x2d68; a zero first word branches to
   0x5a8869d, which loads r15 = [future+0x2d68];
4. the record: tx_hash (+0x10..+0x30) is the 32-byte output of a 200-byte
   sponge state with +0xd0 = 0x88 and +0xd8 = 1, updated (slot 0x64e0148)
   with the bytes [r15+0x18] / [r15+0x20] and finalized (slot 0x64e0150);
   signed_actions (+0x0 pointer, +0x8 length) is the Ok payload (tag word
   0x1a2) of decoder slot 0x64e87f0 over the same bytes, freed as
   capacity * 0x168 bytes.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses; ends are exclusive.
"""
import argparse
import bisect
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-mempool-txs-record-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

GLOBAL, GLOBAL_SLOT = 0x64ffe50, 0x64e0f88
SETTER, SETTER_SLOT = 0x51cf360, 0x64e7428
POLL = 0x5a82670
SLOTS = {GLOBAL_SLOT: GLOBAL, SETTER_SLOT: SETTER, 0x64e0148: 0x5cda910,
         0x64e0150: 0x5cdad40, 0x64e87f0: 0x36abb10}
PANIC = (0x91fd5f, b'cannot set both batch_by_block and stream_with_block_info')

FIXED = {
    # setter: argument byte +0x20 gates the only store
    0x51cf3da: '807e2000',              # cmp byte [rsi+0x20], 0
    0x51cf3de: '740a',                  # je 0x51cf3ea                  (skip store)
    0x51cf3e7: 'c60601',                # mov byte [rsi], 1             (rsi = global)
    0x51cf3cd: '0fb65621',              # movzx edx, byte [rsi+0x21]
    0x51cf3d1: '0fb64e22',              # movzx ecx, byte [rsi+0x22]
    0x51cf3ef: '84d2',                  # test dl, dl
    0x51cf3f1: '0f84b5000000',          # je 0x51cf4ac
    0x51cf3f9: '84c9',                  # test cl, cl
    0x51cf3fb: '0f85b9160000',          # jne 0x51d0aba                 (both set -> panic)
    0x51d0ac8: 'be73000000',            # mov esi, 0x73
    # poll: message pair stored, zero first word selects the write path
    0x5a8707c: '4183fc01',              # cmp r12d, 1
    0x5a87080: '0f85c9010000',          # jne 0x5a8724f
    0x5a87261: '48898b90010000',        # mov [rbx+0x190], rcx
    0x5a87268: '48898398010000',        # mov [rbx+0x198], rax
    0x5a8727f: '488983602d0000',        # mov [rbx+0x2d60], rax
    0x5a8728d: '488983682d0000',        # mov [rbx+0x2d68], rax
    0x5a8729b: '4885c0',                # test rax, rax
    0x5a8729e: '0f84f9130000',          # je 0x5a8869d
    0x5a886a4: '4c8bbb682d0000',        # mov r15, [rbx+0x2d68]
    0x5a886b3: '498b7718',              # mov rsi, [r15+0x18]           (bytes)
    0x5a886b7: '498b5720',              # mov rdx, [r15+0x20]           (length)
    # sponge parameters and tx_hash
    0x5a88746: '48c784249006000088000000',  # mov qword [rsp+0x690], 0x88
    0x5a88752: '66c78424980600000100',      # mov word [rsp+0x698], 1
    0x5a8875c: '488dbc24c0050000',      # lea rdi, [rsp+0x5c0]
    0x5a88788: '488db42410230000',      # lea rsi, [rsp+0x2310]
    0x5a88790: 'ba20000000',            # mov edx, 0x20
    # signed_actions
    0x5a887d6: '498b7718',              # mov rsi, [r15+0x18]
    0x5a887da: '498b5720',              # mov rdx, [r15+0x20]
    0x5a887ec: '6681bc24c0050000a201',  # cmp word [rsp+0x5c0], 0x1a2
    0x5a88810: '4c8ba424d0050000',      # mov r12, [rsp+0x5d0]          (pointer)
    0x5a88818: '488b8424d8050000',      # mov rax, [rsp+0x5d8]          (length)
    0x5a88832: 'f30f7f8c2440140000',    # movdqu [rsp+0x1440], xmm1     (hash hi)
    0x5a8883b: 'f30f7f842430140000',    # movdqu [rsp+0x1430], xmm0     (hash lo)
    0x5a88844: '4c89a42420140000',      # mov [rsp+0x1420], r12
    0x5a8884c: '4889842428140000',      # mov [rsp+0x1428], rax
    0x5a8885c: '488d942420140000',      # lea rdx, [rsp+0x1420]         (record)
    0x5a8887a: '4969f668010000',        # imul rsi, r14, 0x168
}
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x51cf3e0, b'\x48\x8b\x35', 7, GLOBAL_SLOT),
    (0x51d0aba, b'\x48\x8d\x3d', 7, PANIC[0]),
    (0x2aec025, b'\xff\x15', 6, SETTER_SLOT),
    (0x2cb7645, b'\xff\x15', 6, SETTER_SLOT),
    (0x4e3ec36, b'\x48\x8b\x05', 7, GLOBAL_SLOT),
    (0x5a88764, b'\xff\x15', 6, 0x64e0148),
    (0x5a88798, b'\xff\x15', 6, 0x64e0150),
    (0x5a887e6, b'\xff\x15', 6, 0x64e87f0),
    (0x5a88864, b'\xe8', 5, 0x4e3eaa0),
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
    if type(value) not in (Path, type(Path())):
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
            if type(key) not in (str, int, bytes, tuple):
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


def _exact_tables():
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(GLOBAL, "global", 1 << 64, -(1 << 63))
    _exact_int(GLOBAL_SLOT, "global slot", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_tuple(PANIC, "panic")
    _exact_pinned(PANIC, "panic")
    _exact_int(POLL, "poll", 1 << 64, -(1 << 63))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_int(SETTER, "setter", 1 << 64, -(1 << 63))
    _exact_int(SETTER_SLOT, "setter slot", 1 << 64, -(1 << 63))
    _exact_str(SHA256, "sha256")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_path(TARGET, "target")

def read_va(data, va, size):
    _exact_data(data)
    _exact_int(va, "address")
    _exact_int(size, "size")
    _exact_tables()
    matches = [s for s in sections(data)
               if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = matches[0]['offset'] + va - matches[0]['address']
    return data[off:off + size]


def fixed(data, va, expect):
    _exact_data(data)
    _exact_int(va, "address")
    _exact_hex_text(expect, "expected")
    _exact_tables()
    if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
        raise ValueError(f'instruction at {va:#x} changed')


def rip_target(data, va, prefix, length):
    _exact_data(data)
    _exact_int(va, "address")
    if type(prefix) is not bytes or not prefix:
        raise ValueError("prefix must be exact nonempty bytes")
    _exact_int(length, "length", 64)
    if length <= len(prefix):
        raise ValueError("length must exceed its prefix")
    _exact_tables()
    raw = read_va(data, va, length)
    if raw[:len(prefix)] != prefix:
        raise ValueError(f'instruction at {va:#x} changed')
    return va + length + struct.unpack_from('<i', raw, len(prefix))[0]


def relative_relocations(data):
    _exact_data(data)
    _exact_tables()
    rel = {}
    for sec in sections(data):
        if sec['type'] != 4:
            continue
        if sec['size'] % 24:
            raise ValueError(f"relocation section {sec['name']} is truncated")
        for va, info, addend in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
            if info & 0xffffffff == 8:
                rel[va] = addend
    return rel


def text(data):
    _exact_data(data)
    _exact_tables()
    sec = next(s for s in sections(data) if s['name'] == '.text')
    return sec['address'], data[sec['offset']:sec['offset'] + sec['size']]


def slot_calls(data, slot):
    _exact_data(data)
    _exact_int(slot, "slot")
    _exact_tables()
    base, code = text(data)
    out = []
    for m in re.finditer(rb'\xff\x15', code):
        i = m.start()
        if i + 6 <= len(code) and base + i + 6 + struct.unpack_from('<i', code, i + 2)[0] == slot:
            out.append(base + i)
    return out


def frame_starts(fdes):
    _exact_fdes(fdes)
    _exact_tables()
    ordered = sorted(fdes, key=lambda f: f['start'])
    starts = [f['start'] for f in ordered]

    def frame(va):
        _exact_int(va, "address")
        _exact_tables()
        i = bisect.bisect_right(starts, va) - 1
        if i < 0 or not ordered[i]['start'] <= va < ordered[i]['end']:
            raise ValueError(f'{va:#x} has no FDE')
        return ordered[i]['start'], ordered[i]['end']
    return frame




def slot_loads(data, slot):
    """`mov r64, [rip+disp32]` loads of a GOT slot, with the 3 bytes after each."""
    _exact_data(data)
    _exact_int(slot, "slot")
    _exact_tables()
    base, code = text(data)
    out = []
    for m in re.finditer(rb'[\x48\x4c]\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', code):
        i = m.start()
        if i + 10 <= len(code) and base + i + 7 + struct.unpack_from('<i', code, i + 3)[0] == slot:
            out.append((base + i, code[i + 7:i + 10]))
    return out


def bind(data, fdes):
    _exact_data(data)
    _exact_fdes(fdes)
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in SLOTS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    into_global = sorted(k for k, v in rel.items() if GLOBAL <= v < GLOBAL + 8)
    if into_global != [GLOBAL_SLOT]:
        raise ValueError('global slot census changed')
    bss = next(s for s in sections(data) if s['name'] == '.bss')
    if not bss['address'] <= GLOBAL < bss['address'] + bss['size']:
        raise ValueError('global left .bss')
    if read_va(data, PANIC[0], len(PANIC[1])) != PANIC[1]:
        raise ValueError('panic text changed')

    frame = frame_starts(fdes)
    loads = slot_loads(data, GLOBAL_SLOT)
    reads = [va for va, nxt in loads if nxt == b'\x0f\xb6\x00']
    writes = [va for va, nxt in loads if nxt[:2] == b'\xc6\x06']
    if len(reads) + len(writes) != len(loads) or [frame(v)[0] for v in writes] != [SETTER]:
        raise ValueError('global access census changed')
    setter_calls = slot_calls(data, SETTER_SLOT)
    if frame(0x5a88864)[0] != POLL or frame(0x5a8724f)[0] != POLL:
        raise ValueError('poll extent changed')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'global_byte': {
            'address': hex(GLOBAL) + ' (.bss, zero at load)',
            'got_slot': hex(GLOBAL_SLOT),
            'slot_loads': len(loads),
            'reads_movzx_byte': len(reads),
            'read_functions': len({frame(v) for v in reads}),
            'writes': [hex(v) + ' slot load, ' + hex(v + 7) + ' mov byte [rsi], 1' for v in writes],
        },
        'setter': {
            'fn': hex(SETTER),
            'slot': hex(SETTER_SLOT),
            'calls': [hex(v) for v in setter_calls],
            'store_condition': 'argument byte +0x20 != 0 (0x51cf3da)',
            'both_flags_panic': 'argument bytes +0x21 and +0x22 both set -> %s %r (len 0x73 passed)'
                                % (hex(PANIC[0]), PANIC[1].decode()),
        },
        'poll_path': {
            'fn': hex(POLL),
            'store': 'r12d != 1 -> pair (rcx, rax) to future +0x190/+0x198, copied to +0x2d60/+0x2d68',
            'select': '+0x2d60 == 0 -> 0x5a8869d, r15 = [future+0x2d68]',
            'input': 'bytes [r15+0x18], length [r15+0x20]',
        },
        'record': {
            'address': 'rsp+0x1420, passed at 0x5a8885c to 0x4e3eaa0',
            'tx_hash': '+0x10..+0x30 = 32-byte finalize (slot 0x64e0150 -> 0x5cdad40) of a 200-byte sponge '
                       'state at rsp+0x5c0 with +0xd0 = 0x88 and +0xd8 = 1, updated with the input '
                       '(slot 0x64e0148 -> 0x5cda910)',
            'signed_actions': '+0x0 pointer, +0x8 length from the Ok payload (tag word 0x1a2) of slot '
                              '0x64e87f0 -> 0x36abb10 over the same input; freed as capacity * 0x168',
        },
        'gates_changed': False,
    }


def render(result):
    _exact_result(result)
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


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
    g = result['global_byte']
    print(f"loads={g['slot_loads']} reads={g['reads_movzx_byte']} writes={len(g['writes'])}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
